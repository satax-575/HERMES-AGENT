"""SQLite schema, PRAGMAs, forward-only migrations, and append-only audit triggers."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB_PATH = os.environ.get("CAREEROS_DB_PATH", "/data/careeros.db")

MIGRATIONS: list[tuple[int, str]] = [
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS provenance_records (
            provenance_id TEXT PRIMARY KEY,
            source_type TEXT NOT NULL,
            source_ref TEXT NOT NULL,
            retrieved_at TEXT NOT NULL,
            trust_level TEXT NOT NULL DEFAULT 'untrusted'
                CHECK (trust_level IN ('untrusted', 'user_verified', 'system')),
            content_hash TEXT NOT NULL,
            extraction_status TEXT NOT NULL DEFAULT 'raw'
                CHECK (extraction_status IN ('raw', 'extracted', 'validated', 'rejected')),
            uncertainty TEXT
        );

        CREATE TABLE IF NOT EXISTS profile_facts (
            fact_id TEXT PRIMARY KEY,
            fact_key TEXT NOT NULL,
            value_json TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'proposed'
                CHECK (status IN ('proposed', 'approved', 'rejected', 'deleted')),
            proposer_role TEXT NOT NULL,
            provenance_id TEXT REFERENCES provenance_records(provenance_id),
            approved_by TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS proposed_actions (
            action_id TEXT PRIMARY KEY,
            idempotency_key TEXT NOT NULL UNIQUE,
            action_type TEXT NOT NULL
                CHECK (action_type IN ('send_email', 'send_message', 'submit_application', 'publish_post', 'mock_email')),
            target_destination TEXT NOT NULL,
            content_json TEXT NOT NULL,
            attachments_json TEXT NOT NULL,
            action_hash TEXT NOT NULL,
            proposer_role TEXT NOT NULL,
            provenance TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending_approval'
                CHECK (status IN (
                    'proposed', 'pending_approval', 'approved', 'rejected',
                    'cancelled', 'expired', 'revoked', 'executing',
                    'succeeded', 'failed_definitive', 'uncertain'
                )),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_actions_proposer_status
            ON proposed_actions(proposer_role, status);

        CREATE TABLE IF NOT EXISTS approvals (
            approval_id TEXT PRIMARY KEY,
            action_id TEXT NOT NULL REFERENCES proposed_actions(action_id),
            action_hash TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
            decided_by TEXT NOT NULL,
            decided_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            consumed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS action_executions (
            execution_id TEXT PRIMARY KEY,
            action_id TEXT NOT NULL REFERENCES proposed_actions(action_id),
            approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(approval_id),
            state TEXT NOT NULL
                CHECK (state IN ('executing', 'succeeded', 'failed_definitive', 'uncertain')),
            attempt_count INTEGER NOT NULL DEFAULT 1,
            external_ref TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            last_error TEXT,
            reconciled_at TEXT,
            reconciliation_outcome TEXT
                CHECK (reconciliation_outcome IS NULL OR reconciliation_outcome IN (
                    'confirmed_sent', 'confirmed_absent', 'still_uncertain'
                ))
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            actor TEXT NOT NULL,
            event_type TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            payload_redacted TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
        BEFORE UPDATE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE forbidden');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
        BEFORE DELETE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'audit_events is append-only: DELETE forbidden');
        END;
        """,
    ),
    (
        2,
        """
        CREATE TABLE IF NOT EXISTS mock_external_outbox (
            external_ref TEXT PRIMARY KEY,
            action_id TEXT NOT NULL,
            action_hash TEXT NOT NULL,
            target_destination TEXT NOT NULL,
            sent_at TEXT NOT NULL
        );
        """,
    ),
    (
        3,
        """
        CREATE TABLE IF NOT EXISTS email_sync_state (
            account_key TEXT PRIMARY KEY,
            last_history_id TEXT NOT NULL DEFAULT '',
            backfill_floor_ts TEXT NOT NULL DEFAULT '',
            last_success_at TEXT NOT NULL DEFAULT '',
            consecutive_failures INTEGER NOT NULL DEFAULT 0,
            last_error_redacted TEXT NOT NULL DEFAULT '',
            quota_backoff_until TEXT NOT NULL DEFAULT ''
        );

        INSERT OR IGNORE INTO email_sync_state (account_key) VALUES ('primary');

        CREATE TABLE IF NOT EXISTS email_threads (
            thread_id TEXT PRIMARY KEY,
            subject_sanitized TEXT NOT NULL,
            latest_message_ts TEXT NOT NULL,
            message_count INTEGER NOT NULL DEFAULT 1,
            summary_short TEXT NOT NULL DEFAULT '',
            classification TEXT NOT NULL DEFAULT 'other',
            is_important INTEGER NOT NULL DEFAULT 0 CHECK (is_important IN (0, 1)),
            uncertainty TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );

        -- Strictly NO raw body, raw HTML, or raw MIME columns anywhere in schema v3.
        CREATE TABLE IF NOT EXISTS email_messages (
            message_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL REFERENCES email_threads(thread_id),
            rfc_message_id TEXT NOT NULL DEFAULT '',
            sender_addr TEXT NOT NULL,
            sender_display TEXT NOT NULL DEFAULT '',
            recipient_addrs TEXT NOT NULL DEFAULT '',
            received_ts TEXT NOT NULL,
            labels_json TEXT NOT NULL DEFAULT '[]',
            subject_sanitized TEXT NOT NULL,
            snippet_sanitized TEXT NOT NULL DEFAULT '',
            attachment_meta_json TEXT NOT NULL DEFAULT '[]',
            has_attachments INTEGER NOT NULL DEFAULT 0 CHECK (has_attachments IN (0, 1)),
            body_sha256 TEXT NOT NULL,
            trust_level TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust_level = 'untrusted'),
            classification TEXT NOT NULL DEFAULT 'other',
            priority_score REAL NOT NULL DEFAULT 0.0,
            is_important INTEGER NOT NULL DEFAULT 0 CHECK (is_important IN (0, 1)),
            summary_short TEXT NOT NULL DEFAULT '',
            action_required INTEGER NOT NULL DEFAULT 0 CHECK (action_required IN (0, 1)),
            extraction_status TEXT NOT NULL DEFAULT 'pending'
                CHECK (extraction_status IN ('pending', 'pre_classified', 'validated', 'rejected', 'worker_error')),
            uncertainty TEXT NOT NULL DEFAULT '',
            ingested_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_email_messages_thread ON email_messages(thread_id);
        CREATE INDEX IF NOT EXISTS idx_email_messages_received ON email_messages(received_ts DESC);

        CREATE TABLE IF NOT EXISTS email_entities (
            entity_id TEXT PRIMARY KEY,
            message_id TEXT NOT NULL REFERENCES email_messages(message_id) ON DELETE CASCADE,
            entity_type TEXT NOT NULL,
            value_text TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0.0,
            uncertainty TEXT NOT NULL DEFAULT '',
            extraction_status TEXT NOT NULL DEFAULT 'validated'
        );

        CREATE TABLE IF NOT EXISTS email_alerts (
            alert_id TEXT PRIMARY KEY,
            alert_type TEXT NOT NULL
                CHECK (alert_type IN ('sync_failure', 'quota_exhausted', 'auth_revoked', 'token_scope_error', 'history_expired')),
            severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
            detail_redacted TEXT NOT NULL,
            created_at TEXT NOT NULL,
            resolved_at TEXT
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS email_fts USING fts5(
            message_id UNINDEXED,
            subject_sanitized,
            sender_addr,
            summary_short,
            entities_text
        );

        CREATE TABLE IF NOT EXISTS sent_message_reconciliation (
            execution_id TEXT PRIMARY KEY REFERENCES action_executions(execution_id),
            action_id TEXT NOT NULL REFERENCES proposed_actions(action_id),
            rfc_message_id TEXT NOT NULL DEFAULT '',
            gmail_message_id TEXT NOT NULL DEFAULT '',
            recipient_to TEXT NOT NULL DEFAULT '',
            subject_sanitized TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL DEFAULT 'pending'
                CHECK (state IN ('pending', 'confirmed_sent', 'confirmed_absent', 'still_uncertain')),
            match_mode TEXT NOT NULL DEFAULT '',
            reconcile_attempts INTEGER NOT NULL DEFAULT 0,
            last_checked_at TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        4,
        """
        -- Step 0 (Part 2 fix): Gmail rewrites Message-ID, so reconciliation binds action_id + normalized body SHA-256 + time window.
        ALTER TABLE sent_message_reconciliation ADD COLUMN body_sha256 TEXT NOT NULL DEFAULT '';
        ALTER TABLE sent_message_reconciliation ADD COLUMN sent_after_epoch INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE sent_message_reconciliation ADD COLUMN header_preserved INTEGER;
        """,
    ),
    (
        5,
        """
        -- Part 3 (3.1 - 3.8): Memory, knowledge, conflicts, commitments, embeddings, tombstones, cascade state.
        ALTER TABLE profile_facts ADD COLUMN source_trust TEXT NOT NULL DEFAULT 'user_typed'
            CHECK (source_trust IN ('user_typed', 'email_derived', 'web'));
        ALTER TABLE profile_facts ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0;
        ALTER TABLE profile_facts ADD COLUMN uncertainty TEXT NOT NULL DEFAULT '';
        ALTER TABLE profile_facts ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE profile_facts ADD COLUMN superseded_by TEXT;
        ALTER TABLE profile_facts ADD COLUMN conflict_group_id TEXT;
        ALTER TABLE profile_facts ADD COLUMN deleted_at TEXT;
        ALTER TABLE profile_facts ADD COLUMN deleted_reason TEXT;

        CREATE TABLE IF NOT EXISTS scrub_control (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            allow_scrub INTEGER NOT NULL DEFAULT 0 CHECK (allow_scrub IN (0, 1))
        );
        INSERT OR IGNORE INTO scrub_control (id, allow_scrub) VALUES (1, 0);

        CREATE TABLE IF NOT EXISTS fact_history (
            history_id TEXT PRIMARY KEY,
            fact_id TEXT NOT NULL REFERENCES profile_facts(fact_id),
            version INTEGER NOT NULL,
            previous_value_json TEXT,
            new_value_json TEXT,
            change_type TEXT NOT NULL
                CHECK (change_type IN ('proposed', 'approved', 'edited', 'rejected', 'superseded', 'deleted', 'scrubbed')),
            changed_by TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            source_ref TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TRIGGER IF NOT EXISTS trg_fact_history_no_update
        BEFORE UPDATE ON fact_history
        WHEN (SELECT allow_scrub FROM scrub_control WHERE id = 1) = 0
        BEGIN
            SELECT RAISE(ABORT, 'fact_history is append-only: UPDATE forbidden');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_fact_history_no_delete
        BEFORE DELETE ON fact_history
        BEGIN
            SELECT RAISE(ABORT, 'fact_history is append-only: DELETE forbidden');
        END;

        CREATE TABLE IF NOT EXISTS fact_conflicts (
            conflict_id TEXT PRIMARY KEY,
            fact_key TEXT NOT NULL,
            fact_id_a TEXT NOT NULL REFERENCES profile_facts(fact_id),
            fact_id_b TEXT NOT NULL REFERENCES profile_facts(fact_id),
            status TEXT NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'resolved_keep_a', 'resolved_keep_b', 'resolved_both', 'dismissed')),
            detected_at TEXT NOT NULL,
            resolved_at TEXT,
            resolved_by TEXT
        );

        -- Knowledge items (NO CV/resume/cover-letter kinds — Charter Amendment 7)
        CREATE TABLE IF NOT EXISTS knowledge_items (
            item_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL CHECK (kind IN ('user_note', 'project_description')),
            title_sanitized TEXT NOT NULL,
            body_normalized TEXT NOT NULL,
            body_sha256 TEXT NOT NULL,
            source_trust TEXT NOT NULL DEFAULT 'user_typed'
                CHECK (source_trust IN ('user_typed', 'email_derived', 'web')),
            provenance_id TEXT REFERENCES provenance_records(provenance_id),
            extraction_status TEXT NOT NULL DEFAULT 'validated'
                CHECK (extraction_status IN ('validated', 'rejected')),
            tags_json TEXT NOT NULL DEFAULT '[]',
            uncertainty TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            deleted_at TEXT
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
            entity_type UNINDEXED,
            entity_id UNINDEXED,
            title,
            content_text,
            source_trust UNINDEXED
        );

        CREATE TABLE IF NOT EXISTS embeddings (
            emb_id TEXT PRIMARY KEY,
            entity_type TEXT NOT NULL CHECK (entity_type IN ('fact', 'knowledge', 'email_summary')),
            entity_id TEXT NOT NULL,
            model_name TEXT NOT NULL,
            model_digest TEXT NOT NULL,
            dimensions INTEGER NOT NULL CHECK (dimensions > 0),
            normalization TEXT NOT NULL DEFAULT 'l2',
            vector_blob BLOB NOT NULL,
            chunk_index INTEGER NOT NULL DEFAULT 0,
            source_sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_embeddings_entity ON embeddings(entity_type, entity_id);

        CREATE TABLE IF NOT EXISTS commitments (
            commitment_id TEXT PRIMARY KEY,
            title_sanitized TEXT NOT NULL,
            counterparty TEXT NOT NULL DEFAULT '',
            due_date TEXT NOT NULL DEFAULT '',
            owner TEXT NOT NULL DEFAULT 'user',
            source_type TEXT NOT NULL CHECK (source_type IN ('email', 'user', 'note')),
            source_ref TEXT NOT NULL DEFAULT '',
            source_trust TEXT NOT NULL CHECK (source_trust IN ('user_typed', 'email_derived', 'web')),
            status TEXT NOT NULL DEFAULT 'candidate'
                CHECK (status IN ('candidate', 'confirmed', 'rejected', 'completed', 'cancelled', 'deleted')),
            uncertainty TEXT NOT NULL DEFAULT '',
            confirmed_by TEXT,
            confirmed_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS memory_deletion_tombstones (
            tombstone_id TEXT PRIMARY KEY,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            value_hmac TEXT NOT NULL,
            deleted_by TEXT NOT NULL,
            cascaded_targets_json TEXT NOT NULL,
            deleted_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS deletion_cascades (
            cascade_id TEXT PRIMARY KEY,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('db_done', 'hermes_pending', 'complete')),
            created_at TEXT NOT NULL,
            completed_at TEXT
        );
        """,
    ),
    (
        6,
        """
        -- Part 5 (5.1 - 5.7): Networking & Content.
        -- Generic channel registry (NO WhatsApp row/column/enum; NO CHECK constraint listing channels).
        CREATE TABLE IF NOT EXISTS channel_registry (
            channel_key TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
            egress_adapter TEXT NOT NULL DEFAULT ''
        );

        INSERT OR IGNORE INTO channel_registry (channel_key, display_name, enabled, egress_adapter) VALUES
            ('email', 'Email', 1, 'gmail-executor'),
            ('linkedin', 'LinkedIn', 1, 'linkedin-executor'),
            ('instagram', 'Instagram', 1, 'instagram-executor');

        CREATE TABLE IF NOT EXISTS contacts (
            contact_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            relationship_label TEXT NOT NULL DEFAULT 'acquaintance',
            status TEXT NOT NULL DEFAULT 'candidate'
                CHECK (status IN ('candidate', 'confirmed', 'rejected', 'expired', 'deleted')),
            source_trust TEXT NOT NULL DEFAULT 'email_derived'
                CHECK (source_trust IN ('user_typed', 'email_derived', 'web')),
            notes_sanitized TEXT NOT NULL DEFAULT '',
            last_interaction_at TEXT NOT NULL DEFAULT '',
            expires_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            deleted_at TEXT
        );

        CREATE TABLE IF NOT EXISTS contact_channels (
            channel_id TEXT PRIMARY KEY,
            contact_id TEXT NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
            channel_key TEXT NOT NULL REFERENCES channel_registry(channel_key),
            handle_normalized TEXT NOT NULL,
            is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
            created_at TEXT NOT NULL,
            UNIQUE (channel_key, handle_normalized)
        );

        CREATE INDEX IF NOT EXISTS idx_contact_channels_contact ON contact_channels(contact_id);

        CREATE TABLE IF NOT EXISTS contact_interactions (
            interaction_id TEXT PRIMARY KEY,
            contact_id TEXT NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
            channel_key TEXT NOT NULL REFERENCES channel_registry(channel_key),
            direction TEXT NOT NULL CHECK (direction IN ('in', 'out')),
            occurred_at TEXT NOT NULL,
            thread_id TEXT NOT NULL DEFAULT '',
            summary_short TEXT NOT NULL DEFAULT '',
            source_ref TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_contact_interactions_contact ON contact_interactions(contact_id, occurred_at DESC);

        -- Suppression list stores HMAC-SHA256 only (zero plaintext addresses).
        CREATE TABLE IF NOT EXISTS contact_suppression (
            handle_hmac TEXT PRIMARY KEY,
            channel_key TEXT NOT NULL REFERENCES channel_registry(channel_key),
            deleted_at TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT ''
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS contacts_fts USING fts5(
            contact_id UNINDEXED,
            display_name,
            relationship_label,
            notes_sanitized
        );

        -- Separate from email_alerts (which holds operational sync errors only).
        CREATE TABLE IF NOT EXISTS linkedin_alerts (
            alert_id TEXT PRIMARY KEY,
            message_id TEXT NOT NULL UNIQUE,
            alert_type TEXT NOT NULL DEFAULT 'general',
            title_sanitized TEXT NOT NULL DEFAULT '',
            company_sanitized TEXT NOT NULL DEFAULT '',
            link_text_inert TEXT NOT NULL DEFAULT '',
            trust_level TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust_level = 'untrusted'),
            received_ts TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        -- Drafts: outreach, follow_up, post ONLY (no CV/resume/cover letter — Charter Amendment 7).
        CREATE TABLE IF NOT EXISTS drafts (
            draft_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL CHECK (kind IN ('outreach', 'follow_up', 'post')),
            channel_key TEXT NOT NULL REFERENCES channel_registry(channel_key),
            contact_id TEXT REFERENCES contacts(contact_id),
            commitment_id TEXT REFERENCES commitments(commitment_id),
            subject_sanitized TEXT NOT NULL DEFAULT '',
            body_text TEXT NOT NULL DEFAULT '',
            body_sha256 TEXT NOT NULL DEFAULT '',
            segments_json TEXT NOT NULL DEFAULT '[]',
            snapshot_hash TEXT NOT NULL DEFAULT '',
            validation_status TEXT NOT NULL DEFAULT 'pending'
                CHECK (validation_status IN ('pending', 'valid', 'invalid')),
            validation_errors_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL DEFAULT 'draft'
                CHECK (status IN ('draft', 'validated', 'in_review', 'approved', 'posted_manually', 'published', 'archived', 'rejected')),
            action_id TEXT REFERENCES proposed_actions(action_id),
            planned_date TEXT NOT NULL DEFAULT '',
            schedule_not_before TEXT NOT NULL DEFAULT '',
            schedule_not_after TEXT NOT NULL DEFAULT '',
            media_sha256 TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_drafts_status ON drafts(status);
        CREATE INDEX IF NOT EXISTS idx_drafts_contact ON drafts(contact_id);

        CREATE TABLE IF NOT EXISTS outbound_cap_ledger (
            ledger_id TEXT PRIMARY KEY,
            action_id TEXT NOT NULL UNIQUE REFERENCES proposed_actions(action_id),
            action_type TEXT NOT NULL,
            recipient_hmac TEXT NOT NULL DEFAULT '',
            channel_key TEXT NOT NULL REFERENCES channel_registry(channel_key),
            local_day TEXT NOT NULL,
            is_thread_reply INTEGER NOT NULL DEFAULT 0 CHECK (is_thread_reply IN (0, 1)),
            state TEXT NOT NULL CHECK (state IN ('reserved', 'executing', 'succeeded', 'uncertain', 'failed_definitive')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_cap_ledger_day ON outbound_cap_ledger(action_type, local_day, state);
        CREATE INDEX IF NOT EXISTS idx_cap_ledger_rcpt ON outbound_cap_ledger(recipient_hmac, state, created_at);

        CREATE TABLE IF NOT EXISTS settings (
            setting_key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        -- Publish kill switch: default OFF (false) for both LinkedIn and Instagram.
        INSERT OR IGNORE INTO settings (setting_key, value_json, updated_by, updated_at) VALUES
            ('publish_enabled_linkedin', 'false', 'system', '2026-12-22T00:00:00.000000Z'),
            ('publish_enabled_instagram', 'false', 'system', '2026-12-22T00:00:00.000000Z'),
            ('send_email_daily_cap', '25', 'system', '2026-12-22T00:00:00.000000Z'),
            ('send_email_cooldown_days', '3', 'system', '2026-12-22T00:00:00.000000Z'),
            ('publish_post_daily_cap', '10', 'system', '2026-12-22T00:00:00.000000Z');
        """,
    ),
    (
        7,
        """
        -- Phase 5E (Charter Amendment 12): Minimal job feed, criteria, and deterministic fit.
        CREATE TABLE IF NOT EXISTS job_preferences (
            pref_id TEXT PRIMARY KEY,
            roles_json TEXT NOT NULL DEFAULT '[]',
            keywords_json TEXT NOT NULL DEFAULT '[]',
            locations_json TEXT NOT NULL DEFAULT '[]',
            remote_ok INTEGER NOT NULL DEFAULT 1 CHECK (remote_ok IN (0, 1)),
            must_have_skills_json TEXT NOT NULL DEFAULT '[]',
            nice_to_have_skills_json TEXT NOT NULL DEFAULT '[]',
            exclusions_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS job_sources (
            source_key TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            allowed_host TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
            rate_limit_rpm INTEGER NOT NULL DEFAULT 10,
            last_fetch_at TEXT NOT NULL DEFAULT '',
            last_error_redacted TEXT NOT NULL DEFAULT ''
        );

        INSERT OR IGNORE INTO job_sources (source_key, display_name, allowed_host, enabled, rate_limit_rpm) VALUES
            ('mock', 'Mock Job Source', 'mock-jobs.local', 1, 60),
            ('greenhouse', 'Greenhouse Public Board', 'boards-api.greenhouse.io', 0, 10),
            ('lever', 'Lever Public Postings', 'api.lever.co', 0, 10),
            ('ashby', 'Ashby Public Board', 'api.ashbyhq.com', 0, 10),
            ('adzuna', 'Adzuna India API (Personal)', 'api.adzuna.com', 0, 10),
            ('linkedin_alert', 'LinkedIn Job Alert Emails', '', 0, 60),
            ('linkedin_dummy', 'Optional LinkedIn Dummy Reader', 'www.linkedin.com', 0, 1);

        CREATE TABLE IF NOT EXISTS jobs (
            job_id TEXT PRIMARY KEY,
            source_key TEXT NOT NULL REFERENCES job_sources(source_key),
            source_ref TEXT NOT NULL,
            canonical_key TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            company TEXT NOT NULL,
            location TEXT NOT NULL DEFAULT '',
            posted_at TEXT NOT NULL DEFAULT '',
            url_inert TEXT NOT NULL DEFAULT '',
            description_text TEXT NOT NULL DEFAULT '',
            trust_level TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust_level = 'untrusted'),
            status TEXT NOT NULL DEFAULT 'new'
                CHECK (status IN ('new', 'interested', 'applied', 'ignored', 'expired')),
            fetched_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
        CREATE INDEX IF NOT EXISTS idx_jobs_source ON jobs(source_key);

        CREATE TABLE IF NOT EXISTS job_criteria (
            criterion_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
            kind TEXT NOT NULL CHECK (kind IN ('must', 'nice')),
            requirement_text TEXT NOT NULL,
            evidence_snippet TEXT NOT NULL DEFAULT '',
            extraction_status TEXT NOT NULL DEFAULT 'validated'
                CHECK (extraction_status IN ('validated', 'rejected', 'pending'))
        );

        CREATE TABLE IF NOT EXISTS job_fit (
            fit_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
            criterion_id TEXT NOT NULL REFERENCES job_criteria(criterion_id) ON DELETE CASCADE,
            verdict TEXT NOT NULL CHECK (verdict IN ('met', 'missing', 'unknown')),
            cited_fact_id TEXT,
            summary_note TEXT NOT NULL DEFAULT ''
        );

        INSERT OR IGNORE INTO settings (setting_key, value_json, updated_by, updated_at) VALUES
            ('jobs_fetcher_enabled', 'false', 'system', '2026-12-22T00:00:00.000000Z'),
            ('linkedin_reader_enabled', 'false', 'system', '2026-12-22T00:00:00.000000Z'),
            ('linkedin_reader_daily_cap', '30', 'system', '2026-12-22T00:00:00.000000Z');
        """,
    ),
    (
        8,
        """
        -- Phase 5F-1: Read-only Gmail monitoring signals (no full bodies; 90d expiry).
        CREATE TABLE IF NOT EXISTS mail_signals (
            signal_id TEXT PRIMARY KEY,
            gmail_message_ref TEXT NOT NULL UNIQUE,
            category TEXT NOT NULL CHECK (category IN ('job_alert', 'recruiter_reply', 'interview_invite', 'deadline_action', 'application_status', 'other')),
            confidence REAL NOT NULL DEFAULT 1.0,
            reason TEXT NOT NULL DEFAULT '',
            title_sanitized TEXT NOT NULL DEFAULT '',
            company_sanitized TEXT NOT NULL DEFAULT '',
            deadline_date TEXT NOT NULL DEFAULT '',
            trust_level TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust_level = 'untrusted'),
            status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'seen', 'actioned', 'dismissed')),
            commitment_proposal_id TEXT,
            related_job_id TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_mail_signals_cat_status ON mail_signals(category, status);

        CREATE TABLE IF NOT EXISTS ask_log (
            ask_id TEXT PRIMARY KEY,
            question_sanitized TEXT NOT NULL,
            cited_ids_json TEXT NOT NULL DEFAULT '[]',
            refused INTEGER NOT NULL DEFAULT 0 CHECK (refused IN (0, 1)),
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        9,
        """
        -- Dashboard Build (Part 7-lite, Assistant, Instagram, Jobs statuses).
        -- 1. Rebuild jobs table to allow full manual dashboard statuses while preserving existing rows.
        PRAGMA foreign_keys=OFF;
        CREATE TABLE IF NOT EXISTS jobs_v9 (
            job_id TEXT PRIMARY KEY,
            source_key TEXT NOT NULL REFERENCES job_sources(source_key),
            source_ref TEXT NOT NULL,
            canonical_key TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            company TEXT NOT NULL,
            location TEXT NOT NULL DEFAULT '',
            posted_at TEXT NOT NULL DEFAULT '',
            url_inert TEXT NOT NULL DEFAULT '',
            description_text TEXT NOT NULL DEFAULT '',
            trust_level TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust_level = 'untrusted'),
            status TEXT NOT NULL DEFAULT 'new'
                CHECK (status IN ('new', 'saved', 'interested', 'applied', 'interview', 'rejected', 'ignored', 'expired')),
            fetched_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        INSERT OR IGNORE INTO jobs_v9
            (job_id, source_key, source_ref, canonical_key, title, company, location, posted_at, url_inert, description_text, trust_level, status, fetched_at, expires_at)
        SELECT job_id, source_key, source_ref, canonical_key, title, company, location, posted_at, url_inert, description_text, trust_level, status, fetched_at, expires_at
        FROM jobs;
        DROP TABLE jobs;
        ALTER TABLE jobs_v9 RENAME TO jobs;
        CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
        CREATE INDEX IF NOT EXISTS idx_jobs_source ON jobs(source_key);
        PRAGMA foreign_keys=ON;

        -- 2. Productivity (Part 7-lite): tasks, task proposals (Hermes), reminders, daily_briefing, scheduler_state.
        CREATE TABLE IF NOT EXISTS tasks (
            task_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            due_at TEXT NOT NULL DEFAULT '',
            priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high')),
            status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'cancelled')),
            source_ref TEXT NOT NULL DEFAULT '',
            proposer_role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_tasks_status_due ON tasks(status, due_at);

        CREATE TABLE IF NOT EXISTS task_proposals (
            proposal_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            due_at TEXT NOT NULL DEFAULT '',
            priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high')),
            source_ref TEXT NOT NULL DEFAULT '',
            proposer_role TEXT NOT NULL DEFAULT 'agent',
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
            created_at TEXT NOT NULL,
            decided_at TEXT
        );

        CREATE TABLE IF NOT EXISTS reminders (
            reminder_id TEXT PRIMARY KEY,
            task_id TEXT REFERENCES tasks(task_id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            remind_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'due', 'snoozed', 'dismissed')),
            snoozed_until TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_reminders_status ON reminders(status, remind_at);

        CREATE TABLE IF NOT EXISTS daily_briefing (
            briefing_date TEXT PRIMARY KEY,
            summary_text TEXT NOT NULL,
            stats_json TEXT NOT NULL DEFAULT '{}',
            llm_summary TEXT NOT NULL DEFAULT '',
            source_mode TEXT NOT NULL DEFAULT 'deterministic' CHECK (source_mode IN ('deterministic', 'deterministic+llm')),
            generated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scheduler_state (
            job_name TEXT PRIMARY KEY,
            last_run_at TEXT NOT NULL DEFAULT '',
            next_run_at TEXT NOT NULL DEFAULT '',
            last_status TEXT NOT NULL DEFAULT 'never',
            last_error_redacted TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );

        -- 3. Local Assistant chat conversations (7-day retention with secure delete).
        CREATE TABLE IF NOT EXISTS chat_conversations (
            conv_id TEXT PRIMARY KEY,
            title TEXT NOT NULL DEFAULT 'New conversation',
            context_mode TEXT NOT NULL DEFAULT 'facts,jobs,tasks',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS chat_messages (
            msg_id TEXT PRIMARY KEY,
            conv_id TEXT NOT NULL REFERENCES chat_conversations(conv_id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
            content TEXT NOT NULL,
            sources_json TEXT NOT NULL DEFAULT '[]',
            tokens_per_sec REAL NOT NULL DEFAULT 0.0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_chat_messages_conv ON chat_messages(conv_id, created_at);

        -- 4. Instagram connection status (mock default; real OFF by default).
        CREATE TABLE IF NOT EXISTS instagram_connections (
            conn_id TEXT PRIMARY KEY,
            ig_user_id TEXT NOT NULL DEFAULT '',
            username TEXT NOT NULL DEFAULT '',
            account_type TEXT NOT NULL DEFAULT 'UNKNOWN',
            mode TEXT NOT NULL DEFAULT 'mock' CHECK (mode IN ('mock', 'real')),
            status TEXT NOT NULL DEFAULT 'disconnected',
            last_checked_at TEXT NOT NULL DEFAULT '',
            last_error_redacted TEXT NOT NULL DEFAULT ''
        );
        INSERT OR IGNORE INTO instagram_connections (conn_id, mode, status) VALUES ('primary', 'mock', 'mock_ready');

        -- 5. Dashboard defaults in settings.
        INSERT OR IGNORE INTO settings (setting_key, value_json, updated_by, updated_at) VALUES
            ('quiet_hours_start', '"22:00"', 'system', '2026-12-22T00:00:00.000000Z'),
            ('quiet_hours_end', '"07:00"', 'system', '2026-12-22T00:00:00.000000Z'),
            ('daily_briefing_time', '"08:30"', 'system', '2026-12-22T00:00:00.000000Z'),
            ('chat_retention_days', '7', 'system', '2026-12-22T00:00:00.000000Z'),
            ('chat_model', '"qwen3.5:4b"', 'system', '2026-12-22T00:00:00.000000Z'),
            ('instagram_mode', '"mock"', 'system', '2026-12-22T00:00:00.000000Z');
        """,
    ),
    (
        10,
        """
        -- Part 8 (8.5, 8.6, 8.8 - 8.12): Unified Opportunity & Application Intelligence.
        -- Extends existing jobs model with opportunity_type, deadline, lab/fellowship metadata.
        -- No CV, resume, or cover-letter generation anywhere (Charter Amendment 7).
        ALTER TABLE jobs ADD COLUMN opportunity_type TEXT NOT NULL DEFAULT 'job'
            CHECK (opportunity_type IN ('job', 'internship', 'fellowship', 'research_position'));
        ALTER TABLE jobs ADD COLUMN deadline_at TEXT NOT NULL DEFAULT '';
        ALTER TABLE jobs ADD COLUMN institution_or_lab TEXT NOT NULL DEFAULT '';
        ALTER TABLE jobs ADD COLUMN funding_or_stipend TEXT NOT NULL DEFAULT '';
        ALTER TABLE jobs ADD COLUMN eligibility_note TEXT NOT NULL DEFAULT '';

        CREATE TABLE IF NOT EXISTS opportunity_status_history (
            history_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
            old_status TEXT NOT NULL,
            new_status TEXT NOT NULL,
            changed_by TEXT NOT NULL DEFAULT 'console-user',
            note TEXT NOT NULL DEFAULT '',
            changed_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_opp_hist_job ON opportunity_status_history(job_id, changed_at DESC);

        CREATE TABLE IF NOT EXISTS opportunity_scores (
            job_id TEXT PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
            total_score REAL NOT NULL DEFAULT 0.0,
            must_total INTEGER NOT NULL DEFAULT 0,
            must_met INTEGER NOT NULL DEFAULT 0,
            must_missing INTEGER NOT NULL DEFAULT 0,
            nice_total INTEGER NOT NULL DEFAULT 0,
            nice_met INTEGER NOT NULL DEFAULT 0,
            blocked_by_missing_must INTEGER NOT NULL DEFAULT 0 CHECK (blocked_by_missing_must IN (0, 1)),
            uncertainty TEXT NOT NULL DEFAULT '',
            explanation_json TEXT NOT NULL DEFAULT '{}',
            scored_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS application_checklists (
            item_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
            label TEXT NOT NULL,
            criterion_id TEXT REFERENCES job_criteria(criterion_id) ON DELETE SET NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'not_applicable')),
            due_at TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_app_chk_job ON application_checklists(job_id);

        -- Records ONLY references/SHA-256 hashes of USER-PREPARED materials; never generates CVs or cover letters.
        CREATE TABLE IF NOT EXISTS submitted_materials (
            material_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
            material_kind TEXT NOT NULL CHECK (material_kind IN ('cv_ref', 'cover_letter_ref', 'portfolio_link', 'transcript_ref', 'answer_note', 'other')),
            label TEXT NOT NULL,
            file_ref_or_url TEXT NOT NULL DEFAULT '',
            sha256_hash TEXT NOT NULL DEFAULT '',
            submitted_at TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_sub_mat_job ON submitted_materials(job_id);

        CREATE TABLE IF NOT EXISTS application_outcomes (
            outcome_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
            outcome TEXT NOT NULL CHECK (outcome IN ('in_progress', 'interview', 'offer', 'rejected', 'withdrawn', 'ghosted', 'accepted')),
            feedback_note TEXT NOT NULL DEFAULT '',
            recorded_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_app_out_job ON application_outcomes(job_id, recorded_at DESC);
        """,
    ),
    (
        11,
        """
        -- Part 7 remainder (7.4, 7.5, 7.7, 7.8): Scoped workflow templates, run logs & recovery, evaluation.
        -- Workflows are strictly user-defined, approval-gated, cannot raise caps, touch kill switches, or call Hermes tools.
        CREATE TABLE IF NOT EXISTS workflow_templates (
            workflow_id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            action_kind TEXT NOT NULL CHECK (action_kind IN ('refresh_briefing', 'purge_expired_jobs', 'purge_expired_signals', 'purge_expired_chats', 'check_reminders', 'rescore_opportunities')),
            description TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
            requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval IN (1)),
            created_by TEXT NOT NULL DEFAULT 'console-user',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        INSERT OR IGNORE INTO workflow_templates (workflow_id, name, action_kind, description, enabled, requires_approval, created_at, updated_at) VALUES
            ('wf-briefing', 'Rebuild Daily Briefing', 'refresh_briefing', 'Recomputes deterministic briefing from SQLite tables.', 1, 1, '2026-12-22T00:00:00.000000Z', '2026-12-22T00:00:00.000000Z'),
            ('wf-purge-jobs', 'Purge Expired Jobs', 'purge_expired_jobs', 'Expires unmarked jobs past 60-day retention and clears descriptions.', 1, 1, '2026-12-22T00:00:00.000000Z', '2026-12-22T00:00:00.000000Z'),
            ('wf-purge-signals', 'Purge Expired Mail Signals', 'purge_expired_signals', 'Deletes mail signals past 90-day retention.', 1, 1, '2026-12-22T00:00:00.000000Z', '2026-12-22T00:00:00.000000Z'),
            ('wf-rescore-opps', 'Rescore Opportunities', 'rescore_opportunities', 'Runs deterministic Part 8 scoring on all non-expired opportunities.', 1, 1, '2026-12-22T00:00:00.000000Z', '2026-12-22T00:00:00.000000Z');

        CREATE TABLE IF NOT EXISTS workflow_runs (
            run_id TEXT PRIMARY KEY,
            workflow_id TEXT NOT NULL REFERENCES workflow_templates(workflow_id) ON DELETE CASCADE,
            approval_ref TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('executing', 'succeeded', 'failed_definitive', 'uncertain')),
            triggered_by TEXT NOT NULL DEFAULT 'console-user',
            result_summary TEXT NOT NULL DEFAULT '',
            error_redacted TEXT NOT NULL DEFAULT '',
            started_at TEXT NOT NULL,
            finished_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_wf_runs_wf ON workflow_runs(workflow_id, started_at DESC);
        """,
    ),
    (
        12,
        """
        -- Part 6 (6.1 - 6.8): Technical Growth (local user entry + approved facts + job criteria; zero scraping).
        CREATE TABLE IF NOT EXISTS target_roles (
            role_id TEXT PRIMARY KEY,
            title TEXT NOT NULL UNIQUE,
            required_skills_json TEXT NOT NULL DEFAULT '[]',
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS learning_goals (
            goal_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            skill_area TEXT NOT NULL,
            target_level INTEGER NOT NULL DEFAULT 3 CHECK (target_level BETWEEN 1 AND 5),
            current_level INTEGER NOT NULL DEFAULT 1 CHECK (current_level BETWEEN 1 AND 5),
            target_date TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'completed', 'archived')),
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS curriculum_items (
            item_id TEXT PRIMARY KEY,
            goal_id TEXT REFERENCES learning_goals(goal_id) ON DELETE SET NULL,
            title TEXT NOT NULL,
            resource_kind TEXT NOT NULL DEFAULT 'doc' CHECK (resource_kind IN ('course', 'book', 'doc', 'video', 'practice_set', 'other')),
            url_inert TEXT NOT NULL DEFAULT '',
            est_hours REAL NOT NULL DEFAULT 0.0,
            status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'in_progress', 'completed', 'dropped')),
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS growth_projects (
            project_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            repo_url_inert TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'active', 'completed', 'paused', 'archived')),
            planned_milestone TEXT NOT NULL DEFAULT '',
            due_date TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        -- Project-to-skill linkage strictly referencing approved profile_facts (Part 6.5 / 6.6).
        CREATE TABLE IF NOT EXISTS project_skill_links (
            link_id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL REFERENCES growth_projects(project_id) ON DELETE CASCADE,
            skill_name TEXT NOT NULL,
            fact_id TEXT REFERENCES profile_facts(fact_id) ON DELETE SET NULL,
            evidence_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE (project_id, skill_name)
        );

        CREATE TABLE IF NOT EXISTS practice_logs (
            log_id TEXT PRIMARY KEY,
            goal_id TEXT REFERENCES learning_goals(goal_id) ON DELETE SET NULL,
            project_id TEXT REFERENCES growth_projects(project_id) ON DELETE SET NULL,
            topic TEXT NOT NULL,
            minutes INTEGER NOT NULL CHECK (minutes > 0 AND minutes <= 1440),
            outcome_note TEXT NOT NULL DEFAULT '',
            practiced_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_practice_logs_date ON practice_logs(practiced_at DESC);

        CREATE TABLE IF NOT EXISTS growth_reviews (
            review_id TEXT PRIMARY KEY,
            review_date TEXT NOT NULL,
            summary_note TEXT NOT NULL,
            focus_next TEXT NOT NULL DEFAULT '',
            stats_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        );
        """,
    ),
    (
        13,
        """
        -- Mailbox identity binding & mismatch alerting (prevents cross-account sync/send).
        ALTER TABLE email_sync_state ADD COLUMN mailbox_email TEXT;

        CREATE TABLE IF NOT EXISTS email_alerts_v13 (
            alert_id TEXT PRIMARY KEY,
            alert_type TEXT NOT NULL
                CHECK (alert_type IN ('sync_failure', 'quota_exhausted', 'auth_revoked', 'token_scope_error', 'history_expired', 'mailbox_mismatch')),
            severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
            detail_redacted TEXT NOT NULL,
            created_at TEXT NOT NULL,
            resolved_at TEXT
        );

        INSERT INTO email_alerts_v13 (alert_id, alert_type, severity, detail_redacted, created_at, resolved_at)
        SELECT alert_id, alert_type, severity, detail_redacted, created_at, resolved_at FROM email_alerts;

        DROP TABLE email_alerts;
        ALTER TABLE email_alerts_v13 RENAME TO email_alerts;
        """,
    ),
    (
        14,
        """
        -- Job-alert pipeline fix: add unparsed_job_alert signal category and enable inert linkedin.com links on linkedin_alert source.
        CREATE TABLE IF NOT EXISTS mail_signals_v14 (
            signal_id TEXT PRIMARY KEY,
            gmail_message_ref TEXT NOT NULL UNIQUE,
            category TEXT NOT NULL CHECK (category IN ('job_alert', 'unparsed_job_alert', 'recruiter_reply', 'interview_invite', 'deadline_action', 'application_status', 'other')),
            confidence REAL NOT NULL DEFAULT 1.0,
            reason TEXT NOT NULL DEFAULT '',
            title_sanitized TEXT NOT NULL DEFAULT '',
            company_sanitized TEXT NOT NULL DEFAULT '',
            deadline_date TEXT NOT NULL DEFAULT '',
            trust_level TEXT NOT NULL DEFAULT 'untrusted' CHECK (trust_level = 'untrusted'),
            status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'seen', 'actioned', 'dismissed')),
            commitment_proposal_id TEXT,
            related_job_id TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        INSERT INTO mail_signals_v14
            (signal_id, gmail_message_ref, category, confidence, reason, title_sanitized, company_sanitized, deadline_date, trust_level, status, commitment_proposal_id, related_job_id, created_at, expires_at)
        SELECT
            signal_id, gmail_message_ref, category, confidence, reason, title_sanitized, company_sanitized, deadline_date, trust_level, status, commitment_proposal_id, related_job_id, created_at, expires_at
        FROM mail_signals;

        DROP TABLE mail_signals;
        ALTER TABLE mail_signals_v14 RENAME TO mail_signals;
        CREATE INDEX IF NOT EXISTS idx_mail_signals_cat_status ON mail_signals(category, status);

        UPDATE job_sources SET allowed_host = 'linkedin.com' WHERE source_key = 'linkedin_alert' AND (allowed_host = '' OR allowed_host IS NULL);
        """,
    ),
    (
        15,
        """
        -- Store sanitized plain-text email bodies locally in SQLite so /threads/<id> displays
        -- complete readable messages and real attachment descriptors (local disk only, never sent externally).
        ALTER TABLE email_messages ADD COLUMN body_text TEXT NOT NULL DEFAULT '';
        """,
    ),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def connect_db(db_path: str = DEFAULT_DB_PATH, *, check_same_thread: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA secure_delete=ON;")
    return conn


def get_pragmas(conn: sqlite3.Connection) -> dict[str, object]:
    jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
    bt = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
    return {"journal_mode": str(jm).lower(), "foreign_keys": int(fk), "busy_timeout": int(bt)}


def migrate(db_path: str = DEFAULT_DB_PATH) -> dict[str, object]:
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = connect_db(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                checksum TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )
        applied = {
            int(r["version"]): r["checksum"]
            for r in conn.execute("SELECT version, checksum FROM schema_migrations").fetchall()
        }
        newly_applied: list[int] = []
        for version, sql in MIGRATIONS:
            checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()
            if version in applied:
                if applied[version] != checksum:
                    raise RuntimeError(f"Migration {version} checksum mismatch!")
                continue
            conn.executescript(sql)
            conn.execute(
                "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?, ?, ?)",
                (version, checksum, utc_now_iso()),
            )
            newly_applied.append(version)
        current_ver = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] or 0
        return {"current_version": int(current_ver), "applied": newly_applied, "pragmas": get_pragmas(conn)}
    finally:
        conn.close()

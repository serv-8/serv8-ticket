-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
-- SPDX-License-Identifier: Apache-2.0

-- Serv8:Ticket - incident and service request management. Eight domain
-- tables, all env-scoped and FORCE-RLS (design `serv8-ticket/DESIGN.md`
-- section 3).

CREATE SCHEMA IF NOT EXISTS ticket;

-- ---------------------------------------------------------------------------
-- ticket_states - the tenant-editable state vocabulary
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.ticket_states (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    code            TEXT NOT NULL,
    name            TEXT NOT NULL,
    state_kind      TEXT NOT NULL CHECK (state_kind IN ('open', 'pending', 'closed')),
    ignores_escalation BOOLEAN NOT NULL DEFAULT false,
    is_default_new  BOOLEAN NOT NULL DEFAULT false,
    is_default_close BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ticket_states_env_code_key UNIQUE (env_id, code),
    -- A closed state never ignores escalation: a closed ticket has no clocks.
    CONSTRAINT ticket_states_closed_never_exempt CHECK (
        NOT (state_kind = 'closed' AND ignores_escalation)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS ticket_states_one_default_new
    ON ticket.ticket_states (env_id) WHERE is_default_new;

-- ---------------------------------------------------------------------------
-- ticket_channels - where demand arrives
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.ticket_channels (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    code            TEXT NOT NULL,
    webhook_secret_ref TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ticket_channels_env_code_key UNIQUE (env_id, code)
);

-- ---------------------------------------------------------------------------
-- requester_addresses - one person, many addresses
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.requester_addresses (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    subject         TEXT NOT NULL,
    address         TEXT NOT NULL,
    address_kind    TEXT NOT NULL DEFAULT 'email'
        CHECK (address_kind IN ('email', 'phone', 'chat')),
    is_primary      BOOLEAN NOT NULL DEFAULT false,
    is_verified     BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- An address identifies one person within an environment; a second person
    -- claiming the same address is a data defect, not a second identity.
    CONSTRAINT requester_addresses_env_address_key UNIQUE (env_id, address)
);

CREATE INDEX IF NOT EXISTS idx_ticket_addresses_subject
    ON ticket.requester_addresses (env_id, subject);

-- ---------------------------------------------------------------------------
-- tickets - the record
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.tickets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    ticket_type     TEXT NOT NULL CHECK (ticket_type IN ('incident', 'request')),
    state           TEXT NOT NULL DEFAULT 'new',
    title           TEXT NOT NULL,
    body            TEXT NOT NULL,
    requester_sub   TEXT NOT NULL,
    requester_address_id UUID REFERENCES ticket.requester_addresses (id) ON DELETE RESTRICT,
    item_id         UUID,
    service_level_id UUID,
    commitment_rule_id UUID,
    commitment_decision JSONB,
    sla_tto_id      UUID,
    sla_ttu_id      UUID,
    sla_ttr_id      UUID,
    priority        SMALLINT CHECK (priority BETWEEN 1 AND 4),
    urgency         TEXT,
    impact          TEXT,
    channel         TEXT NOT NULL DEFAULT 'api',
    channel_detail  TEXT,
    external_id     TEXT,
    -- Set when an agent run claims the ticket; cleared by the same completion
    -- path. A stale value is corrected by reconciliation, never by a handler.
    assigned_agent  TEXT,
    agent_in_flight BOOLEAN NOT NULL DEFAULT false,
    assigned_sub    TEXT,
    -- Denormalised deadlines, written only by the deadline path (single
    -- writer). Every one carries the instant it was computed.
    response_due_at         TIMESTAMPTZ,
    response_escalation_at  TIMESTAMPTZ,
    resolve_due_at          TIMESTAMPTZ,
    resolve_escalation_at   TIMESTAMPTZ,
    update_due_at           TIMESTAMPTZ,
    update_escalation_at    TIMESTAMPTZ,
    next_escalation_at      TIMESTAMPTZ,
    deadlines_computed_at   TIMESTAMPTZ,
    tto_passed      BOOLEAN NOT NULL DEFAULT false,
    ttu_passed      BOOLEAN NOT NULL DEFAULT false,
    ttr_passed      BOOLEAN NOT NULL DEFAULT false,
    escalated       BOOLEAN NOT NULL DEFAULT false,
    -- Customer-pending accumulation. The clock is paused iff `pending_since`
    -- is non-null, and `pending_since` is non-null iff the state is
    -- awaiting_customer.
    pending_total_minutes INTEGER NOT NULL DEFAULT 0 CHECK (pending_total_minutes >= 0),
    pending_since   TIMESTAMPTZ,
    current_sla_level INTEGER NOT NULL DEFAULT 0,
    awaiting_approval BOOLEAN NOT NULL DEFAULT false,
    approval_ref    UUID,
    opened_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    reopened_at     TIMESTAMPTZ,
    last_agent_contact_at TIMESTAMPTZ,
    first_response_at TIMESTAMPTZ,
    resolved_at     TIMESTAMPTZ,
    closed_at       TIMESTAMPTZ,
    resolution_code TEXT,
    -- Intake is idempotent per external message identity.
    CONSTRAINT tickets_env_channel_external_key UNIQUE (env_id, channel, external_id),
    -- The clock-pause pairing, expressed in storage.
    CONSTRAINT tickets_pending_pairing CHECK (
        (state = 'awaiting_customer' AND pending_since IS NOT NULL)
        OR (state <> 'awaiting_customer' AND pending_since IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_ticket_tickets_env_state
    ON ticket.tickets (env_id, state);
CREATE INDEX IF NOT EXISTS idx_ticket_tickets_next_escalation
    ON ticket.tickets (env_id, next_escalation_at) WHERE state NOT IN ('closed', 'rejected');
CREATE INDEX IF NOT EXISTS idx_ticket_tickets_requester
    ON ticket.tickets (env_id, requester_sub);
CREATE INDEX IF NOT EXISTS idx_ticket_tickets_item
    ON ticket.tickets (env_id, item_id) WHERE item_id IS NOT NULL;

-- A ticket cannot reach resolved without a resolution code, and cannot reach
-- closed without a resolution. Enforced in storage as well as in the domain
-- layer, so no code path can skip them.
CREATE OR REPLACE FUNCTION ticket.guard_ticket_conclusion() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    IF NEW.state = 'resolved' AND (NEW.resolution_code IS NULL OR NEW.resolution_code = '') THEN
        RAISE EXCEPTION 'a ticket cannot be resolved without a resolution code'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'closed' AND NEW.resolved_at IS NULL THEN
        RAISE EXCEPTION 'a ticket cannot be closed before it was resolved'
            USING ERRCODE = 'check_violation';
    END IF;
    -- The pending marker follows the state, in both directions.
    IF NEW.state = 'awaiting_customer' AND NEW.pending_since IS NULL THEN
        NEW.pending_since := now();
    END IF;
    IF NEW.state <> 'awaiting_customer' AND OLD.state = 'awaiting_customer'
       AND NEW.pending_since IS NOT NULL THEN
        NEW.pending_total_minutes := OLD.pending_total_minutes
            + GREATEST(0, (EXTRACT(EPOCH FROM (now() - NEW.pending_since)) / 60)::int);
        NEW.pending_since := NULL;
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS tickets_conclusion ON ticket.tickets;
CREATE TRIGGER tickets_conclusion
    BEFORE INSERT OR UPDATE ON ticket.tickets
    FOR EACH ROW EXECUTE FUNCTION ticket.guard_ticket_conclusion();

-- ---------------------------------------------------------------------------
-- ticket_messages - one thread, requester-visible and internal
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.ticket_messages (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    ticket_id       UUID NOT NULL REFERENCES ticket.tickets (id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    author_sub      TEXT NOT NULL,
    author_kind     TEXT NOT NULL DEFAULT 'human'
        CHECK (author_kind IN ('human', 'agent', 'system')),
    body            TEXT NOT NULL,
    internal        BOOLEAN NOT NULL DEFAULT false,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ticket_messages_seq_key UNIQUE (ticket_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_ticket_messages_ticket
    ON ticket.ticket_messages (env_id, ticket_id, seq);

-- ---------------------------------------------------------------------------
-- ticket_links - relationships to other domain records
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.ticket_links (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    ticket_id       UUID NOT NULL REFERENCES ticket.tickets (id) ON DELETE CASCADE,
    linked_kind     TEXT NOT NULL
        CHECK (linked_kind IN ('problem', 'change', 'ci', 'duplicate', 'parent')),
    linked_id       UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ticket_links_unique_key UNIQUE (ticket_id, linked_kind, linked_id)
);

-- ---------------------------------------------------------------------------
-- major_incidents - one open declaration per service
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.major_incidents (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    title           TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'declared'
        CHECK (state IN ('declared', 'stabilised', 'closed')),
    item_id         UUID NOT NULL,
    declarer_sub    TEXT NOT NULL,
    war_room_ref    TEXT,
    status_text     TEXT,
    status_approved_by TEXT,
    declared_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    stabilised_at   TIMESTAMPTZ,
    closed_at       TIMESTAMPTZ
);

-- Exactly one open declaration per service: a second declaration while one is
-- live is a conflict, not a separate incident.
CREATE UNIQUE INDEX IF NOT EXISTS major_incidents_one_open_per_service
    ON ticket.major_incidents (env_id, item_id) WHERE state = 'declared';

-- ---------------------------------------------------------------------------
-- request_items - the standard-request fulfilment record
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.request_items (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    ticket_id       UUID NOT NULL REFERENCES ticket.tickets (id) ON DELETE CASCADE,
    catalogue_item_id UUID NOT NULL,
    request_kind    TEXT NOT NULL,
    params          JSONB NOT NULL DEFAULT '{}',
    result          JSONB,
    evidence        JSONB,
    -- A reference into the provider's system. Never credential material.
    provider_ref    TEXT,
    state           TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'awaiting_approval', 'fulfilled', 'failed')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    fulfilled_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_ticket_request_items_ticket
    ON ticket.request_items (env_id, ticket_id);

-- ---------------------------------------------------------------------------
-- validation_workflows - the form-time validation plane
-- ---------------------------------------------------------------------------
-- One workflow per resource kind. The body is a rule list, evaluated with no side
-- effect by the renderer and again by the submit path: a rule enforced on submit
-- but not shown is a trap, and a rule shown but not enforced is decoration.
CREATE TABLE IF NOT EXISTS ticket.validation_workflows (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    resource_kind   TEXT NOT NULL
        CHECK (resource_kind IN ('ticket', 'request', 'major_incident')),
    body            JSONB NOT NULL DEFAULT '{"rules":[]}',
    -- Increments on every replace, so a renderer that cached a projection can
    -- name the version it used and a superseded screen is visibly out of date
    -- rather than quietly wrong.
    version         INTEGER NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT validation_workflows_kind_key UNIQUE (env_id, resource_kind)
);

-- ---------------------------------------------------------------------------
-- RLS: every tenant table, forced
-- ---------------------------------------------------------------------------
DO $$
DECLARE t TEXT;
BEGIN
    FOR t IN
        SELECT c.relname FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'ticket' AND c.relkind = 'r'
          AND c.relname NOT IN ('outbox', 'audit_journal')
    LOOP
        EXECUTE format('ALTER TABLE ticket.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE ticket.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I_dml ON ticket.%I', t, t);
        EXECUTE format(
            'CREATE POLICY %I_dml ON ticket.%I '
            'USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id()) '
            'WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())',
            t, t);
    END LOOP;
END $$;

-- Holder-scoped read: a requester sees their own tickets, and anyone working
-- the queue sees the queue. This narrows the SELECT policy for `tickets`
-- beyond the environment scope; the environment predicate remains the outer
-- bound.
--
-- The desk branch is a SCOPE test on the caller's own token (the scopes ride
-- `app.scopes`, set by `sentin8_set_tenant_context`), not an identity test: any
-- holder of the incident-read scope is a person the environment admits to the
-- queue. Without it the desk signed in, listed zero tickets, and the requester's
-- own ticket was invisible to the agent whose job is to answer it.
DROP POLICY IF EXISTS tickets_dml ON ticket.tickets;
CREATE POLICY tickets_select ON ticket.tickets FOR SELECT
    USING (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
        AND (
            requester_sub = sentin8_current_subject_id()
            OR sentin8_is_env_admin()
            OR sentin8_has_scope('serv8:ticket:incident:read')
        )
    );
CREATE POLICY tickets_insert ON ticket.tickets FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE POLICY tickets_update ON ticket.tickets FOR UPDATE
    USING (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
        AND (
            requester_sub = sentin8_current_subject_id()
            OR sentin8_is_env_admin()
            OR sentin8_has_scope('serv8:ticket:incident:read')
        )
    )
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- An internal message is never visible to the requester's token.
DROP POLICY IF EXISTS ticket_messages_dml ON ticket.ticket_messages;
CREATE POLICY ticket_messages_select ON ticket.ticket_messages FOR SELECT
    USING (
        sentin8_context_initialized()
        AND env_id = sentin8_current_env_id()
        AND (
            sentin8_is_env_admin()
            OR NOT internal
            OR EXISTS (
                SELECT 1 FROM ticket.tickets t
                WHERE t.id = ticket_id
                  AND t.env_id = sentin8_current_env_id()
                  AND t.requester_sub = sentin8_current_subject_id()
                  AND NOT ticket_messages.internal
            )
        )
    );
CREATE POLICY ticket_messages_write ON ticket.ticket_messages FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- Seeds: the documented lifecycle as the tenant's starting state vocabulary.
-- Idempotent, so a re-applied migration converges.
-- ---------------------------------------------------------------------------
INSERT INTO ticket.ticket_states (env_id, code, name, state_kind, ignores_escalation, is_default_new, is_default_close)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'new', 'New', 'open', false, true, false),
    ('00000000-0000-0000-0000-000000000002', 'triaged', 'Triaged', 'open', false, false, false),
    ('00000000-0000-0000-0000-000000000002', 'in_progress', 'In progress', 'open', false, false, false),
    ('00000000-0000-0000-0000-000000000002', 'awaiting_customer', 'Awaiting customer', 'pending', false, false, false),
    ('00000000-0000-0000-0000-000000000002', 'pending_change', 'Pending change', 'pending', true, false, false),
    ('00000000-0000-0000-0000-000000000002', 'resolved', 'Resolved', 'open', false, false, false),
    ('00000000-0000-0000-0000-000000000002', 'closed', 'Closed', 'closed', false, false, true),
    ('00000000-0000-0000-0000-000000000002', 'rejected', 'Rejected', 'closed', false, false, false),
    ('00000000-0000-0000-0000-000000000002', 'major', 'Major incident', 'open', false, false, false),
    ('00000000-0000-0000-0000-000000000002', 'awaiting_approval', 'Awaiting approval', 'pending', true, false, false)
ON CONFLICT (env_id, code) DO UPDATE
    SET name = EXCLUDED.name,
        state_kind = EXCLUDED.state_kind,
        ignores_escalation = EXCLUDED.ignores_escalation;

INSERT INTO ticket.ticket_channels (env_id, code)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'slack'),
    ('00000000-0000-0000-0000-000000000002', 'teams'),
    ('00000000-0000-0000-0000-000000000002', 'email'),
    ('00000000-0000-0000-0000-000000000002', 'phone'),
    ('00000000-0000-0000-0000-000000000002', 'portal'),
    ('00000000-0000-0000-0000-000000000002', 'api')
ON CONFLICT (env_id, code) DO NOTHING;

-- ---------------------------------------------------------------------------
-- outbox - DBX producer (canonical sentin8_outbox DDL, schema "ticket")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ticket_outbox_unrelayed
    ON ticket.outbox (created_at) WHERE relayed = false;
ALTER TABLE ticket.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ticket.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON ticket.outbox;
CREATE POLICY outbox_select ON ticket.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON ticket.outbox;
CREATE POLICY outbox_insert ON ticket.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON ticket.outbox;
CREATE POLICY outbox_update ON ticket.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION ticket.ticket_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('ticket_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON ticket.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON ticket.outbox
    FOR EACH ROW EXECUTE FUNCTION ticket.ticket_notify_outbox();

-- ---------------------------------------------------------------------------
-- audit journal (canonical sentin8_audit DDL, schema "ticket")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ticket.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ticket_audit_journal_unpushed
    ON ticket.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE ticket.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE ticket.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON ticket.audit_journal;
CREATE POLICY audit_journal_dml ON ticket.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- Grants (last: a GRANT on a missing table aborts a fresh bootstrap run)
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA ticket TO serv8_ticket_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    ticket.validation_workflows, ticket.tickets, ticket.ticket_messages, ticket.ticket_links,
    ticket.ticket_channels, ticket.ticket_states, ticket.requester_addresses,
    ticket.major_incidents, ticket.request_items,
    ticket.outbox
    TO serv8_ticket_service;

-- The audit journal is append-only to the service and updatable only for
-- the relay watermark. No DELETE: an audit trail that can be deleted is
-- not an audit trail, and the pusher is what marks a row delivered.
GRANT SELECT, INSERT, UPDATE (pushed, pushed_at) ON ticket.audit_journal
    TO serv8_ticket_service;

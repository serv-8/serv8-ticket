# Serv8:Ticket - Detailed Design Document

> Audience: maintainers and reviewers modifying Incident and Service Request
> Management. For the vertical context read `../DESIGN.md`; for business
> functionality read `BUSINESS.md`.

## 1. Scope & Context

Serv8:Ticket owns ISRM: the ticket record, its conversation, its links to
related records, the channel it arrived on, the requester's contact addresses,
major incidents, and the catalogue request items it fulfils.

**Owns:** `ticket` schema - `tickets`, `ticket_states`, `ticket_messages`,
`ticket_links`, `ticket_channels`, `requester_addresses`, `major_incidents`,
`request_items`, `outbox`, `audit_journal`.

**Does not own:** the catalogue and SLA definitions (`serv8-catalog`), the
breach probability computation (`serv8-ops`), the known error database
(`serv8-problem`), the change that resolves a ticket (`serv8:change`), the CI
affected (`serv8-cmdb`). Those are read through their public APIs or received as
events, never read from their schemas.

### System context

```mermaid
graph TD
    subgraph s8["serv8"]
        TKT["Serv8:Ticket"]
        CAT["Serv8:Catalog"]
        OPS["Serv8:Ops"]
        PRB["Serv8:Problem"]
        CHG["Serv8:Change"]
        CMDB["Serv8:CMDB"]
        AGT["Serv8:Agent"]
        SUP["Serv8:Supplier"]
    end
    subgraph plat["platform"]
        AI["Sentin8:AI"]
        BUS["Sentin8:Bus"]
        FLOW["Sentin8:Flow"]
        BFF["Sentin8:BFF"]
        SYS["Sentin8:Sys"]
        CRON["Sentin8:Cron"]
        AUTH["Sentin8:Auth"]
    end
    EXT["Channels<br/>Slack · Teams · email · portal"]
    IDP["Identity and cloud providers<br/>Okta · Entra · AWS"]
    HUM["Requester · desk agent ·<br/>major incident manager"]

    EXT -->|"signed webhook / M2M"| TKT
    HUM -->|"user token via BFF"| BFF
    BFF --> TKT
    AI -->|"M2M tool dispatch"| TKT
    TKT -->|"public API: catalogue + SLA"| CAT
    TKT -->|"M2M: known error lookup"| PRB
    TKT -->|"M2M: gate evaluate"| AGT
    TKT -->|"Resolver agent tools"| IDP
    TKT -->|"outbox -> produce"| BUS
    TKT -->|"approval workflow"| FLOW
    BUS -->|"breach risk, known error,<br/>change completed"| TKT
    CRON -->|"scheduled agent runs"| AI
    TKT -->|"POST /v1/audit"| SYS
```

### Container view

```mermaid
graph TD
    subgraph api["API layer"]
        A1["/v1/incidents"]
        A2["/v1/requests"]
        A3["/v1/tickets/{id}/messages"]
        A4["/v1/major-incidents"]
        A5["/v1/intake/{channel}"]
        A6["/v1/internal/approvals/{id}/apply"]
        A7["/v1/admin/*"]
    end
    subgraph dom["Domain layer"]
        D1["intake normalisation"]
        D2["ticket state machine"]
        D3["SLA deadline binding<br/>(denormalised, ops-written)"]
        D4["major incident detection"]
        D5["request fulfilment steps"]
    end
    subgraph store["Storage"]
        DB[("ticket schema")]
        OB["ticket.outbox"]
        AJ["ticket.audit_journal"]
    end
    subgraph workers["Workers"]
        C1["breach-risk consumer"]
        C2["known-error consumer"]
        C3["change-completed consumer"]
        C4["env-init consumer"]
        R1["outbox relay"]
        U1["audit pusher"]
    end
    A1 & A2 & A3 & A4 & A5 & A6 & A7 --> D1 & D2 & D4 & D5
    D2 --> D3
    D1 & D2 & D3 & D4 & D5 --> DB
    D2 --> OB
    D2 --> AJ
    C1 & C2 & C3 & C4 --> DB
    R1 --> OB
    U1 --> AJ
```

## 2. Runtime Architecture

### Intake to triage

```mermaid
sequenceDiagram
    autonumber
    participant CH as Channel (Slack/Teams/email/portal)
    participant TKT as Serv8:Ticket
    participant AI as Sentin8:AI
    participant AGT as Serv8:Agent
    participant CAT as Serv8:Catalog
    participant PRB as Serv8:Problem
    participant BUS as Sentin8:Bus

    CH->>TKT: POST /v1/intake/{channel} (webhook secret or M2M)
    TKT->>TKT: normalise to ticket draft (channel, requester, text)
    TKT->>TKT: INSERT ticket state=new
    TKT->>BUS: outbox -> serv8:ticket:incident:created
    BUS-->>AI: SSE consume (triage agent trigger)
    AI->>AGT: resolve binding for "triage"
    AGT-->>AI: {autonomy, owner, thresholds}
    AI->>CAT: GET /v1/items?match=... (classify against catalogue)
    AI->>PRB: M2M GET /v1/known-errors/lookup?embedding=...
    PRB-->>AI: workaround match (or none)
    AI->>TKT: M2M PATCH /v1/incidents/{id} {type, priority, item_id}
    TKT->>TKT: state new -> triaged
    TKT->>BUS: outbox -> serv8:ticket:incident:updated
    alt confidence below threshold
        AI->>TKT: M2M POST /v1/incidents/{id}/request-review
        TKT->>TKT: flag needs_human_triage (stays new)
    end
```

### Standard request fulfilment (the gated write path)

```mermaid
sequenceDiagram
    autonumber
    participant U as Requester
    participant TKT as Serv8:Ticket
    participant AGT as Serv8:Agent
    participant AI as Sentin8:AI
    participant IDP as Identity/Cloud provider
    participant FLOW as Sentin8:Flow
    participant OWN as Process owner
    participant SYS as Sentin8:Sys

    U->>TKT: POST /v1/requests {item_id, params}
    TKT->>TKT: validate against request_items schema
    TKT->>TKT: state new -> triaged (deterministic, no agent)
    TKT->>AI: trigger resolver agent (event)
    AI->>AGT: gate evaluate {risk_class: identity, confidence, spend}
    AGT-->>AI: park (risk class gated)
    AI->>FLOW: approval task (approver = process owner)
    FLOW->>OWN: approve
    OWN->>FLOW: approve
    FLOW->>TKT: POST /v1/internal/approvals/{id}/apply (M2M)
    TKT->>TKT: re-validate gate with approval token
    TKT->>AI: resume resolver with approval
    AI->>IDP: provision (scoped credential)
    IDP-->>AI: ok
    AI->>TKT: M2M POST /v1/requests/{id}/fulfil {evidence}
    TKT->>TKT: state -> resolved
    TKT->>SYS: POST /v1/audit (fulfilment + approver + agent run)
```

### Major incident detection

```mermaid
sequenceDiagram
    autonumber
    participant TKT as Serv8:Ticket
    participant BUS as Sentin8:Bus
    participant AI as Sentin8:AI
    participant FLOW as Sentin8:Flow
    participant MIM as Major incident manager
    participant CH as War-room channel

    TKT->>BUS: incident:created stream (continuous)
    BUS-->>AI: spike detector consumes (windowed count)
    AI->>AI: threshold crossed on item/service cluster
    AI->>TKT: M2M POST /v1/major-incidents {cluster, evidence}
    TKT->>TKT: INSERT major_incidents + link tickets
    TKT->>CH: create war-room (channel adapter M2M)
    TKT->>BUS: outbox -> serv8:ticket:incident:major_declared
    AI->>FLOW: status update draft for approval
    FLOW->>MIM: approve status page text
    MIM->>FLOW: approve
    FLOW->>TKT: apply approved status text
```

## 3. Data Model

```mermaid
erDiagram
    TICKETS ||--o{ TICKET_MESSAGES : "has"
    TICKETS ||--o{ TICKET_LINKS : "relates to"
    TICKETS ||--o{ REQUEST_ITEMS : "fulfils"
    TICKETS }o--o{ MAJOR_INCIDENTS : "linked to"
    MAJOR_INCIDENTS ||--o{ TICKETS : "aggregates"
    TICKET_CHANNELS ||--o{ TICKETS : "delivers"
    REQUESTER_ADDRESSES ||--o{ TICKETS : "raised"
    TICKET_STATES ||--o{ TICKETS : "governs"

    TICKETS {
        uuid id PK
        text ticket_type "incident|request"
        text state
        text title
        text body
        text requester_sub
        uuid requester_address_id FK
        uuid item_id "catalogue item, from catalog API"
        uuid sla_tto_id "response commitment, from catalog"
        uuid sla_ttr_id "resolution commitment, from catalog"
        uuid sla_ttu_id "update commitment, from catalog"
        uuid commitment_rule_id "selection rule that matched"
        jsonb commitment_decision "why this commitment applied"
        text priority "1-4"
        text urgency
        text impact
        text channel "web|email|phone|api|other"
        text channel_detail
        text assigned_agent "agent name or null"
        boolean agent_in_flight
        text assigned_sub "human assignee or null"
        timestamptz response_due_at "denormalised, ops-written"
        timestamptz response_escalation_at "denormalised, ops-written"
        timestamptz resolve_due_at "denormalised, ops-written"
        timestamptz resolve_escalation_at "denormalised, ops-written"
        timestamptz update_due_at "denormalised, ops-written, resets on agent contact"
        timestamptz update_escalation_at "denormalised, ops-written"
        timestamptz next_escalation_at "min of live clocks"
        boolean tto_passed "denormalised, ops-written"
        boolean ttr_passed "denormalised, ops-written"
        boolean ttu_passed "denormalised, ops-written"
        boolean escalated "denormalised, ops-written"
        int pending_total_minutes "customer-wait accumulation"
        timestamptz pending_since "non-null while the clock is paused"
        int current_sla_level "denormalised, ops-written"
        timestamptz opened_at
        timestamptz reopened_at "SLA baseline reset point"
        timestamptz last_agent_contact_at "resets the update clock"
        timestamptz first_response_at
        timestamptz resolved_at
        timestamptz closed_at
        text resolution_code
        uuid env_id
    }
    TICKET_STATES {
        uuid id PK
        text code
        text name
        text state_kind "open|pending|closed"
        boolean ignores_escalation "SLA does not run in this state"
        boolean is_default_new
        boolean is_default_close
        uuid env_id
    }
    REQUESTER_ADDRESSES {
        uuid id PK
        text subject "one person, many addresses"
        text address
        text address_kind "email|phone|chat"
        boolean is_primary
        boolean is_verified
        uuid env_id
    }
    TICKET_MESSAGES {
        uuid id PK
        uuid ticket_id FK
        text author_sub
        text author_kind "human|agent|system"
        text body
        boolean internal
        uuid env_id
        timestamptz at
    }
    TICKET_LINKS {
        uuid id PK
        uuid ticket_id FK
        text linked_kind "problem|change|ci|duplicate|parent"
        uuid linked_id
        uuid env_id
    }
    TICKET_CHANNELS {
        uuid id PK
        text code "slack|teams|email|portal|api"
        text webhook_secret_ref
        uuid env_id
    }
    MAJOR_INCIDENTS {
        uuid id PK
        text title
        text state "declared|stabilised|closed"
        uuid item_id
        uuid declarer_sub
        text war_room_ref
        text status_text
        uuid env_id
    }
    REQUEST_ITEMS {
        uuid id PK
        uuid ticket_id FK
        uuid catalogue_item_id
        text request_kind
        jsonb params
        jsonb result
        text provider_ref
        uuid env_id
    }
```

| Table | RLS | Notes |
|---|---|---|
| `tickets` | env-scoped, holder-scoped read | A requester sees their own tickets; desk agents and env admins see all |
| `ticket_states` | env-scoped | The tenant-editable state vocabulary; `ignores_escalation` exempts a state from all SLA clocks |
| `requester_addresses` | env-scoped | One person (`subject`), many addresses; the ticket references the address used, so a second address from the same person is recognised |
| `ticket_messages` | env-scoped, inherits ticket visibility | `internal = true` messages are hidden from the requester |
| `validation_workflows` | env-scoped | One workflow per resource kind. The body is a rule list evaluated with no side effect by the renderer and again by the submit path; `version` increments on every replace so a cached screen names the version it used |
| `ticket_links` | env-scoped | Polymorphic link; the target is validated by calling the owning service's API, never by a join |
| `ticket_channels` | env-scoped | Webhook secrets stored by reference only |
| `major_incidents` | env-scoped | One open major incident per `(env_id, item_id)` - unique partial index |
| `request_items` | env-scoped | `provider_ref` is a reference, never a credential |

### Two service levels, and why

A ticket carries **two** commitments, because a response promise and a
resolution promise are different promises and frequently come from different
contracts. The model therefore carries two commitment references and two
deadline pairs, never one: a single deadline cannot answer "did we acknowledge"
and "did we fix" at once.

| Field group | Metric | Meaning |
|---|---|---|
| `response_due_at`, `response_escalation_at`, `tto_passed` | TTO | Time to own: how long before a human must acknowledge |
| `resolve_due_at`, `resolve_escalation_at`, `ttr_passed` | TTR | Time to resolve: how long before the ticket must be fixed |

Either commitment may be absent (an internal OLA may promise resolution only);
an absent commitment leaves its columns null, which is distinct from a zero
deadline.

### Three clocks, and the one that resets

A ticket carries up to three commitments because three different things are
being promised, so there are three clocks, not one:

| Clock | Metric | Starts | Stops / resets |
|---|---|---|---|
| First response | `tto` | Ticket opened | Stops permanently once `first_response_at` is set |
| Update (nudge) | `ttu` | Ticket opened, and **restarts on every agent contact** | Stops on close |
| Resolution | `ttr` | Ticket opened (or reopened) | Stops permanently once `resolved_at` is set |

The update clock is the one serv8 was missing. It is what "this customer has
been waiting too long for our next reply" actually means, and it is distinct from
both first response and resolution. `last_agent_contact_at` is the anchor.

`next_escalation_at` is the **minimum of the live clocks**: the first-response
instant while unanswered, the resolution instant while unresolved, and the update
instant always. That single field drives the breach watch and the queue sort.

### Per-state escalation opt-out

A state may declare `ignores_escalation`. While a ticket sits in such a state no
clock runs. This is how a "waiting for a third party" or "on hold by agreement"
state avoids manufacturing a breach the team cannot act on.

### Escalation is a state, not only an event

A ticket that has escalated is in an escalated state, visible in the queue - not
merely a ticket that received a notification. A ticket's derived state therefore
includes `escalated_tto`, `escalated_ttr`, and `escalated_ttu` alongside the base
lifecycle state, so an escalated ticket is filterable and obvious in the queue.

The **base** lifecycle (new, triaged, in progress, awaiting customer, pending
change, resolved, closed, rejected, major) is what transitions are declared over.
Escalation layers on top of it as a derived flag plus the escalation instants, so
a ticket can be both `in_progress` and `escalated_ttr`.

### Reopen resets the baseline

Reopening restarts the resolution clock from the reopen instant, and a deadline
that has already passed is cleared rather than retained as a permanent breach.
A retained breach would make every reopened ticket count against the team
permanently, and would make the breach metric meaningless over time.

```mermaid
stateDiagram-v2
    [*] --> clock_running
    clock_running --> clock_paused: state -> awaiting_customer\n(pending_since = now)
    clock_paused --> clock_running: requester replies\n(pending_total_minutes += now - pending_since)
    clock_running --> clock_frozen: state -> ignores_escalation
    clock_frozen --> clock_running: state leaves the exempt set
    clock_running --> clock_reset: reopened\n(reopened_at = now, deadlines recomputed,\n past deadlines cleared)
    clock_reset --> clock_running
    clock_running --> clock_stopped: resolved or closed
    clock_paused --> clock_stopped: closed while pending
```

The SLA clock stops while the ticket waits on the requester. Without the pause,
a ticket waiting three days for information breaches an SLA the team had no
chance to meet, so the breach metric would be measuring the customer's delay and
attributing it to the team.

```mermaid
stateDiagram-v2
    [*] --> clock_running
    clock_running --> clock_paused: state -> awaiting_customer<br/>(pending_since = now)
    clock_paused --> clock_running: requester replies<br/>(pending_total_minutes += now - pending_since)
    clock_running --> clock_stopped: resolved or closed
    clock_paused --> clock_stopped: closed while pending
```

Effective elapsed time is `now - opened_at - pending_total_minutes` (minus
`now - pending_since` while paused). Both the deadline computation and the breach
probability consume this figure, never the raw wall clock.

State machine: see `../DESIGN.md` §3 "Ticket lifecycle".

## 4. API Surface

| Method | Path | Audience | Authorization | Emits |
|---|---|---|---|---|
| POST | `/v1/intake/{channel}` | channel adapter (M2M or webhook secret) | `serv8:ticket:intake:create` | `incident:created` |
| GET | `/v1/incidents` | user | `serv8:ticket:incident:read` | - |
| POST | `/v1/incidents` | user | `serv8:ticket:incident:create` | `incident:created` |
| GET | `/v1/incidents/{id}` | user | `serv8:ticket:incident:read` | - |
| PATCH | `/v1/incidents/{id}` | agent, desk | `serv8:ticket:incident:update` | `incident:updated` |
| POST | `/v1/incidents/{id}/resolve` | agent, desk | `serv8:ticket:incident:resolve` (gated) | `incident:resolved` |
| POST | `/v1/incidents/{id}/close` | desk, auto | `serv8:ticket:incident:close` | `incident:closed` |
| POST | `/v1/incidents/{id}/reopen` | user, desk | `serv8:ticket:incident:reopen` | `incident:updated` |
| POST | `/v1/incidents/{id}/messages` | user, agent | `serv8:ticket:message:create` | - |
| POST | `/v1/requests` | user | `serv8:ticket:request:create` | `request:created` |
| POST | `/v1/requests/{id}/fulfil` | agent (M2M) | `serv8:ticket:request:fulfil` (gated) | `request:fulfilled` |
| GET | `/v1/incidents/{id}/links` | user, agent | `serv8:ticket:incident:read` | - |
| POST | `/v1/incidents/{id}/links` | desk, agent | `serv8:ticket:incident:update` | - |
| GET | `/v1/incidents/{id}/in-flight` | user, agent | `serv8:ticket:incident:read` | - |
| GET | `/v1/counts/open-demand` | M2M (catalog) | `serv8:ticket:incident:read` | - |
| POST | `/v1/internal/reconcile-agent-in-flight` | scheduler | `serv8:ticket:internal:execute` | - |
| POST | `/v1/major-incidents` | agent (M2M) | `serv8:ticket:major:declare` (gated) | `incident:major_declared` |
| POST | `/v1/major-incidents/{id}/status` | MIM, agent draft | `serv8:ticket:major:status` (gated) | `incident:updated` |
| POST | `/v1/internal/approvals/{id}/apply` | Flow only (M2M) | `serv8:ticket:internal:execute` | - |
| GET | `/v1/admin/ui/{page}` | Dash | `serv8:ticket:admin:ui:read` | - |

## 5. Cross-Cutting Concerns

- **Intake authenticity.** A channel webhook is verified by a shared secret held
  by reference, or by an M2M token with `serv8:ticket:intake:create`. The
  channel code is stamped by the intake adapter, never accepted from the body.
- **Requester identity.** A requester reaching the portal is identified from the
  token. A requester arriving over email is matched against
  `requester_addresses` (one person, many addresses). A matched address resolves
  to its
  `subject`; an unmatched sender becomes a `pending_identity` ticket that a desk
  agent resolves by linking or creating an address, never an anonymous record.
- **Idempotency.** Intake dedupes on `(channel, external_id)` so a redelivered
  webhook does not open a second ticket.
- **SLA fields.** `response_due_at`, `resolve_due_at`, the two escalation
  instants, the two `*_passed` flags, and `current_sla_level` are written only by
  the `serv8:ops` deadline path, which calls `serv8:catalog` `GET /v1/deadline`.
  A ticket handler that writes them is a defect.
- **The pending clock.** Entering `awaiting_customer` sets `pending_since`;
  leaving it folds the interval into `pending_total_minutes`. Any deadline
  recomputation subtracts `pending_total_minutes`, so a ticket does not breach an
  SLA while it is waiting on the requester.
- **Gate enforcement.** `resolve`, `fulfil`, `major:declare`, and `major:status`
  call `serv8:agent` evaluate before applying. A park produces
  `awaiting_approval` on the ticket and a Flow task.
- **Agent in flight.** `agent_in_flight` is set when an agent run claims the
  ticket and cleared on run completion, so the desk UI can show that an agent is
  currently working the record and avoid duplicate effort.
- **Audit.** Every state transition writes `audit_journal` in the same
  transaction; `serv8:ticket:incident:closed` is the terminal audit point.

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    A["POST /v1/incidents/{id}/resolve"] --> B["begin tx"]
    B --> C{"gate evaluate"}
    C -->|allow| D["apply transition<br/>+ outbox row + audit row"]
    C -->|park| E["set awaiting_approval<br/>+ local approval row + audit"]
    C -->|deny / unreachable| F["409 gate_denied<br/>state unchanged"]
    D --> G["commit"]
    E --> G
    G --> H["relay produces event"]
    H -->|failure| I["outbox retains row<br/>retry with backoff"]
    I --> H
    J["consumer receives<br/>breach risk / known error"] -->|handler error| K["no ACK, redeliver"]
    K --> J
    K -->|budget exhausted| L["DLQ + health page warning"]
```

- **Approval arrived but the record moved.** The apply path re-reads the
  ticket state and compares it with the state recorded at park time. A mismatch
  applies nothing and marks the approval stale.
- **Known error consumer lag.** Triage simply finds no match and proceeds to
  classify; the workaround arrives on the next message.
- **Ops breach consumer down.** Deadlines hold their last value with a
  `computed_at` stamp; the desk sees a stale indicator rather than a wrong
  deadline.
- **Major incident channel creation fails.** The declaration succeeds and the
  war-room reference stays empty; the retry is an explicit operator action, so a
  chat outage never blocks a declaration.

## 7. Concurrency & Performance Model

- Capped pool of 3. No advisory locks: serialisation is structural.
- `UNIQUE (env_id, channel, external_id)` on intake; a duplicate is 409 or a
  no-op return of the existing ticket.
- Partial unique index `(env_id, item_id) WHERE state = 'declared'` on major
  incidents enforces one open declaration per service.
- The message append uses a per-ticket sequence with a unique constraint, so a
  retried message is deduped rather than duplicated.
- Consumers process bounded batches; the outbox relay has a bounded in-flight
  window.

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

1. State transitions follow the closed machine in `../DESIGN.md` §3; an
   unlisted transition is refused, not coerced.
2. A ticket carries at most three commitments (TTO, TTU, TTR); each is
   independently absent or present, and an absent commitment leaves its columns
   null rather than zero.
3. A ticket cannot reach `resolved` without a resolution code.
4. A ticket cannot reach `closed` without either a confirmation or the declared
   auto-close window having elapsed.
5. SLA deadline, escalation and `*_passed` fields have exactly one writer (the
   ops deadline path).
6. The SLA clock is paused if and only if `pending_since` is non-null, and
   `pending_since` is non-null if and only if the state is `awaiting_customer`.
7. `pending_total_minutes` only grows within one baseline; it never decreases.
   A reopen **resets** the baseline (`reopened_at`, `pending_total_minutes`) as
   one atomic act with the clock restart, which is the only sanctioned reset.
8. No clock runs while the ticket's state declares `ignores_escalation`, and that
   exemption never advances or consumes a `*_passed` flag.
9. `next_escalation_at` is exactly the minimum of the live clocks: the
   first-response instant while unanswered, the resolution instant while
   unresolved, and the update instant while open. It is derived, never
   independently edited.
10. `last_agent_contact_at` is written only when an agent-authored message is
    appended, and it is the sole anchor for the update clock.
11. A deadline in the past is cleared on reopen rather than retained as a
    permanent breach.
12. The applied commitment is recorded with the selection rule that matched, so
    the choice is auditable; a ticket with no matching rule and no fallback has
    null commitments.
13. A major incident is unique per service while declared.
14. An internal message is never visible to the requester's token.
15. A webhook secret is stored by reference only.
16. A gated action (resolve, fulfil, declare, status) cannot apply without an
    `allow` verdict or an applied approval.
17. Intake is idempotent per external message identity.
18. A request item's `provider_ref` holds no credential material. The check is on
    the shape - a bearer or basic prefix, a token or key assignment, a JWT, an
    AWS-shaped access key - and is deliberately generous: a false positive costs
    an operator one edit, a false negative costs a leak, because a token stored
    in a ticket is a token read by every reader of the ticket.
19. `agent_in_flight` is cleared by the same run-completion path that sets it;
    a stale flag is corrected by the reconciliation job, never by a handler. A
    handler cannot distinguish "the run died" from "the run is slow", and
    guessing wrong on the second steals a ticket from a run that is about to
    finish. The job guesses nothing: it looks only at how long the flag has
    stood, which is the one fact a stale flag always has.
20. A state that declares `ignores_escalation` must also declare a
    `state_kind` of `pending` or `open`; a closed state never ignores escalation
    because a closed ticket has no clocks.

No `unsafe`.

## 9. Testing Strategy

| Layer | Covers |
|---|---|
| Unit | State machine matrix, deadline arithmetic including business hours, holidays and the pending clock, intake normalisation per channel, address matching |
| Integration | RLS requester visibility, intake dedupe, gate park/allow matrix, outbox and consumer durability, major incident uniqueness, pending-clock accumulation across a pause/resume |
| Drift | Table parity; event names match the vertical index; scope names match registration |
| E2E | Email to triaged ticket; request to fulfilment with approval; major incident declaration with status approval; a ticket pausing for a customer reply and not breaching while paused |

## 10. Open Questions

- A merged-ticket model (one parent with several affected requesters) versus the
  current link-to-major-incident shape.
- Whether the auto-close window is per-contract or per-catalogue-item.
- Bulk ticket operations for the desk: the current API is per record.
- Whether a priority change should re-resolve the commitments and recompute the
  deadlines, or keep the deadlines set at triage. Keeping the applied commitment
  and its level on the ticket is the current shape; the recompute question is
  open.
- Whether one person's addresses should be merged by an operator action or only
  by the directory sync.

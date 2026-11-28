# Serv8:Ticket - Business Requirements & Functionality

> Audience: product owners and business analysts. For architecture read
> `README.md`; for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

Serv8:Ticket is where demand enters the organisation and where the majority of
manual effort is removed.

- Every request for help, from every channel, becomes one structured record.
- Classification, priority, and the applicable service level are applied before a
  human touches it.
- Standard requests are fulfilled automatically within an approved scope.
- Major incidents are detected, declared, and communicated without waiting for a
  human to notice the pattern.

## 2. Business Scope (What the Service Provides)

| Capability | What the business gets |
|---|---|
| Omnichannel intake | Slack, Teams, email, phone, portal, and API all normalise into one ticket model |
| Requester identity | One person, many addresses; the ticket records which address it arrived on, so a second address is recognised |
| Classification | Incident versus service request, priority, urgency, impact, and catalogue item, with a confidence threshold |
| Known-error lookup | A documented workaround is offered at triage when one exists |
| Standard fulfilment | Access, software, and password requests executed against the declared provider |
| Three commitments | A first-response deadline, an update deadline that restarts on every agent reply, and a resolution deadline, each derived from its own commitment and target, and each independently optional |
| Clock pause | The clock stops while the customer owes a reply, so time they hold the ticket is not counted against the team |
| Pre-breach escalation | Escalation or priority boost before either deadline, not after |
| Major incidents | Detection, declaration, war-room creation, and status text for approval |
| Conversation | Requester-visible messages and internal notes in one thread |
| Linkage | Links to problems, changes, CIs, duplicates, and parent tickets |

### What the service does NOT own (business boundary)

| Concern | Owner |
|---|---|
| Catalogue items, commitments, targets, and calendars | Serv8:Catalog |
| Breach probability computation | Serv8:Ops |
| Known error database | Serv8:Problem |
| The change that resolves a ticket | Serv8:Change |
| The affected configuration items | Serv8:CMDB |
| The autonomy gate decision | Serv8:Agent |

## 3. Business Capabilities

| Capability | Business rule |
|---|---|
| Intake | Every channel produces the same ticket shape; the channel is a declared value plus free detail, the semantics are not |
| Deduplication | A redelivered message from a channel does not open a second ticket |
| Identity | A portal requester is identified from their sign-in; an email sender is matched against the address register, and an unmatched sender produces a ticket awaiting identity resolution, never an anonymous one |
| Triage | A low-confidence classification leaves the ticket for a human rather than guessing |
| Fulfilment | A standard request is fulfilled only inside the provider scope approved for its risk class |
| Deadlines | Each deadline comes from its own commitment and the target for the ticket's own priority, computed over the contract's calendar including holidays |
| Clock pause | Time the customer holds the ticket is accumulated and excluded from every deadline and breach computation |
| Escalation | Escalation fires on predicted breach of either commitment, before the breach |
| Major incident | One open major incident per service at a time; a declaration is linked to the affected tickets |
| Status communication | Status text is drafted by an agent and published only after approval |
| Closure | Auto-close after the declared window; a recurrence inside the window reopens |

## 4. Business Events (Outbound)

| Event | Fires when |
|---|---|
| `serv8:ticket:incident:created` | An incident is logged on any channel |
| `serv8:ticket:incident:updated` | Classification, assignment, priority, or state changes |
| `serv8:ticket:incident:resolved` | A resolution is applied |
| `serv8:ticket:incident:closed` | A ticket is confirmed closed or auto-closed |
| `serv8:ticket:incident:major_declared` | A major incident is declared |
| `serv8:ticket:request:fulfilled` | A standard request completed successfully |

### Consumed

`serv8:problem:known_error:published`, `serv8:ops:sla:breach_risk:raised`,
`serv8:change:change:completed`, `sentin8:sys:service:updated`.

## 5. Business Rules & Invariants

1. Every ticket belongs to one catalogue item before it is worked.
2. A ticket carries a response commitment and a resolution commitment
   independently; an absent one is absent, not zero.
3. A ticket cannot be resolved without a resolution code.
4. A ticket cannot be closed without confirmation or the auto-close window.
5. Deadline fields have exactly one writer.
6. The clock is paused if and only if the ticket is waiting on the requester.
7. One open major incident per service.
8. Internal notes are never visible to the requester.
9. A gated action (resolve, fulfil, declare, publish status) requires approval.
10. Intake is idempotent per external message.

## 6. Target-User Roles & Use Cases

| Role | Use case |
|---|---|
| Requester | Raise a request over any channel; track it; reopen it if unresolved |
| Service desk agent | Work triaged tickets, handle exceptions, confirm and close |
| Major incident manager | Review the agent's declaration, approve the status text |
| Process owner (ISRM) | Promote the triage and resolver agents; approve gated fulfilment |
| AI agents | Classify, look up known errors, fulfil standard requests, detect spikes |

## 7. KPIs / Success Criteria

| KPI | Target |
|---|---|
| Triage without human handling | 90 percent or more |
| Standard requests fulfilled automatically | 70 percent or more |
| Tickets with deadlines applied from their contract | 100 percent |
| Pre-breach escalations raised before the deadline | Majority of at-risk tickets |
| Major incidents detected before a user report | Majority of cases |
| Reopened tickets with a linked known error or problem | Increasing trend |

## 8. Dependencies & Reliance on Other Services

| Dependency | Reliance | Degradation |
|---|---|---|
| Serv8:Catalog | Catalogue items, commitments, targets, calendars | Tickets park as unclassified rather than guessed |
| Serv8:Problem | Known error lookup at triage | Triage proceeds without a workaround |
| Serv8:Ops | Deadlines and breach risk | Deadlines keep their last value with a staleness indicator |
| Serv8:Agent | Gate decisions | Gated actions refuse; nothing is written unauthorised |
| Sentin8:Flow | Approval tasks | Parked tickets cannot advance |
| Sentin8:Bus | Event propagation | Events buffer in the outbox |
| Provider APIs (identity, cloud) | Request fulfilment | Fulfilment fails visibly; a ticket remains open |

## 9. Acceptance Criteria

1. A message from each supported channel produces one normalised ticket.
2. A duplicate channel delivery produces no second ticket.
3. A confident triage result sets type, priority, and catalogue item without human
   input; a low-confidence result leaves the ticket for a human.
4. A known matching known error is offered during triage.
5. A ticket carries a response deadline and a resolution deadline, each computed
   from its own commitment and the target for its priority, across weekends and
   holidays.
6. A ticket waiting for a customer reply stops accumulating elapsed time, and a
   later reply resumes it, so the ticket is not reported as breaching while it is
   paused.
7. A predicted breach of either commitment raises an escalation before the
   deadline.
8. A standard request is fulfilled end to end behind an approval gate.
9. A multi-user spike produces a major incident declaration with a war room.
10. Status text reaches the status page only after human approval.
11. An internal note never appears in the requester's view.
12. A second email address from an already-known customer is matched to that
    customer rather than creating a new requester.

## 10. Open Business Questions

- A merged-ticket model for one parent with several affected requesters.
- Whether the auto-close window is per contract or per catalogue item.
- Which provider actions may ever be fulfilled without a per-request approval.

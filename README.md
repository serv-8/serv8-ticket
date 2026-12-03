# Serv8:Ticket - Incident & Service Request Service

**Website: [serv.sentin8.dev](https://serv.sentin8.dev/)** - the product pages, the design of record per service, and the security model.

## Summary

Serv8:Ticket implements ISRM. It takes demand from every channel, holds the ticket
as the record of that demand, drives the ticket through a closed state machine,
and hosts the fulfilment of standard service requests.

## Motivation

Intake is where most ITSM cost sits, and where most automation value is available.
A ticket that arrives over email, is classified by hand, and routed by memory costs
minutes per item. The same ticket classified by an agent against the catalogue,
with its SLA already applied and a known workaround attached, costs seconds. The
ticket record must therefore be machine-readable at intake, not after a human has
retyped it.

## Architecture & High-Level Design

```mermaid
graph TD
    subgraph intake["Intake"]
        S["Slack"] --> N["normalise"]
        T["Teams"] --> N
        E["Email"] --> N
        P["Portal"] --> N
    end
    N --> TICK["ticket record<br/>new -> triaged -> in_progress -><br/>resolved -> closed"]
    TICK -->|"event"| AI["Triage / Resolver agents"]
    AI -->|"M2M classify + fulfil"| TICK
    TICK -->|"event"| BUS["Sentin8:Bus"]
    BUS -->|"breach risk, known error"| TICK
    TICK -->|"gated write"| AGT["Serv8:Agent gate"]
```

## Key Traits and Data Structures

- `Ticket`: type (incident or request), state, resolved catalogue item, **two**
  commitments (response and resolution, each independently optional), the
  denormalised deadline and escalation instants with their passed flags, the
  customer-pending accumulator, and the assigned agent.
- `RequesterAddress`: one person, many addresses. The ticket records which address
  it arrived on, so a second address from the same customer is recognised.
- `TicketMessage`: ordered conversation with an `internal` flag that hides a note
  from the requester.
- `MajorIncident`: one open declaration per service, with the war-room reference
  and the approved status text.
- `RequestItem`: the fulfilment record for a standard request, carrying provider
  references (never credentials).

## Rationale, Trade-offs, and Alternatives

**Why one table for incidents and requests.** They share every field that
matters - requester, catalogue item, commitments, deadlines, conversation, links.
Splitting them duplicates nine tenths of the schema and forces a union view for
every report. The `ticket_type` discriminator plus distinct endpoints keeps the
API honest.

**Why three commitments, not one.** A first-response promise, an update promise,
and a resolution promise are different promises. The update clock restarts on
every agent reply, because "keep the customer informed" is a recurring promise
rather than a single one. A single deadline cannot express "acknowledge in 1
hour, keep replying, resolve in 4", and an organisation reporting on SLA
performance needs all three measured separately.

**Why the clock pauses.** A ticket waiting on the requester is not a ticket the
team is failing to work. Accumulated pending time is therefore excluded from
every computation. Without the pause, breach statistics are wrong in the
direction that punishes the team.

**Why deadlines are denormalised.** The SLA scan runs every minute over every open
ticket. Computing deadlines from the contract graph each tick would be a multi-way
join on the hot path. The denormalised fields are written by exactly one writer
(the ops deadline path), which is what keeps them trustworthy.

**Why fulfilment is gated rather than free.** A resolver agent that provisions
access can grant a stranger access to a system. The gate is not bureaucracy; it
is the control that makes autonomous fulfilment ship-able at all.

## Internal Implementation & Invariants

- State transitions follow a closed machine; an unlisted transition is refused.
- Each commitment is independently absent or present; absent is null, never zero.
- A ticket cannot be resolved without a resolution code, or closed without
  confirmation or the auto-close window.
- Deadline fields have exactly one writer.
- The clock is paused if and only if `pending_since` is set, and `pending_since`
  is set if and only if the state is awaiting the customer.
- One open major incident per service.
- An internal message is never visible to the requester.
- Intake is idempotent per external message identity.

## Development

```bash
make build
make enroll
```

## Unresolved Questions / Future Designs

- A merged-ticket model for one parent with several affected requesters.
- Bulk desk operations; the API is per record today.
- Whether the auto-close window belongs to the contract or the catalogue item.

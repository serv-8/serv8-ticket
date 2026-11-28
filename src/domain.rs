// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Ticket
// SPDX-License-Identifier: Apache-2.0

//! Pure domain logic: the ticket lifecycle, the three clocks and the gate
//! decision the domain service applies before a write.
//!
//! Two rules dominate this module, and each is a function rather than prose:
//!
//! 1. **The lifecycle is closed.** An unlisted transition is refused, never
//!    coerced. A state that quietly moves to an adjacent one hides a bug in the
//!    caller.
//! 2. **The clock pauses if and only if the ticket waits on the requester.**
//!    Time the customer holds the ticket is not time the team controls, so a
//!    ticket waiting three days for information must not breach an SLA the team
//!    had no chance to meet.
//!
//! See `DESIGN.md` section 3 ("Two service levels", "Three clocks", "Per-state
//! escalation opt-out", "Reopen resets the baseline") and section 8.

use chrono::{DateTime, Duration, Utc};
use serv8::ticket::contracts::{ClockFlags, ClockState, TicketState};

/// Whether a transition is legal in the closed lifecycle.
pub fn may_transition(from: TicketState, to: TicketState) -> bool {
    from.may_move_to(to)
}

/// Whether a state exempts the ticket from every SLA clock.
///
/// The exemption is data, not code: a tenant may declare a state that
/// `ignores_escalation`, and while a ticket sits in it no clock runs at all.
pub fn state_exempts_sla(state_code: &str, ignores_escalation: bool) -> bool {
    // The state's own declaration is authoritative.
    let _ = state_code;
    ignores_escalation
}

/// The effective elapsed time for a ticket.
///
/// Wall-clock time minus the accumulated pending total minus the currently open
/// pause. Both the deadline computation and the breach probability consume this
/// figure, never the raw wall clock.
pub fn effective_elapsed(
    opened_at: DateTime<Utc>,
    now: DateTime<Utc>,
    clock: &ClockState,
) -> Duration {
    let wall = (now - opened_at).num_seconds().max(0);
    let effective = clock.effective_elapsed_secs(wall).max(0);
    Duration::seconds(effective)
}

/// Fold an elapsed pause into the accumulated total.
///
/// Called when the ticket leaves the awaiting state, so the interval the customer
/// held the ticket is preserved as a number rather than lost with the marker.
pub fn fold_pending(
    previous_total_minutes: i64,
    pending_since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> i64 {
    let elapsed_minutes = (now - pending_since).num_minutes().max(0);
    previous_total_minutes.saturating_add(elapsed_minutes)
}

/// The update clock's anchor.
///
/// The update clock restarts on every agent contact, so it is anchored on
/// `last_agent_contact_at` when one exists and on the ticket's open baseline
/// otherwise. It is distinct from both first response and resolution.
pub fn update_clock_anchor(
    opened_at: DateTime<Utc>,
    reopened_at: Option<DateTime<Utc>>,
    last_agent_contact_at: Option<DateTime<Utc>>,
) -> DateTime<Utc> {
    last_agent_contact_at.or(reopened_at).unwrap_or(opened_at)
}

/// The baseline for the response and resolution clocks after a reopen.
///
/// A reopen restarts the resolution clock from the reopen instant and **clears**
/// a deadline that has already passed. A retained breach would make every
/// reopened ticket count against the team permanently and would make the breach
/// metric meaningless over time.
pub fn baseline_after_reopen(
    reopened_at: DateTime<Utc>,
    previous_flags: ClockFlags,
) -> (DateTime<Utc>, ClockFlags) {
    // The response promise is not restarted by a reopen: it was answered or it
    // was not, and reopening does not un-answer it. Only the resolution and
    // update promises restart.
    let flags = ClockFlags {
        tto_passed: previous_flags.tto_passed,
        ttu_passed: false,
        ttr_passed: false,
    };
    (reopened_at, flags)
}

/// The minimum of the live clocks, which is the field the queue sorts on.
///
/// A stopped clock is never a candidate: once response or resolution is
/// answered, its instant is no longer "about to breach".
pub fn next_escalation(
    response: Option<DateTime<Utc>>,
    update: Option<DateTime<Utc>>,
    resolve: Option<DateTime<Utc>>,
    first_response_at: Option<DateTime<Utc>>,
    resolved_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let mut live: Vec<DateTime<Utc>> = Vec::new();
    // The response clock stops permanently once it is answered.
    if first_response_at.is_none() {
        if let Some(r) = response {
            live.push(r);
        }
    }
    // The resolution clock stops permanently once the ticket is resolved.
    if resolved_at.is_none() {
        if let Some(r) = resolve {
            live.push(r);
        }
    }
    // The update clock is always live while the ticket is open.
    if let Some(u) = update {
        live.push(u);
    }
    live.into_iter().min()
}

/// Whether an escalation flag should be set for one clock.
///
/// Escalation is a **state**, not merely an event: an escalated ticket is
/// filterable in the queue. The instant here is the escalation instant, not the
/// due instant, because escalation fires before the breach by its declared
/// offset.
pub fn should_escalate(
    escalation_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    exempt: bool,
) -> bool {
    if exempt {
        return false;
    }
    match escalation_at {
        Some(at) => now >= at,
        None => false,
    }
}

/// Whether a priority boost is warranted.
///
/// A breach-risk signal raises priority by one step, never more, and never past
/// priority 1. A larger jump would let a single risk computation outrank every
/// other ticket in the queue.
pub fn boost_priority(priority: u8) -> u8 {
    priority.saturating_sub(1).max(1)
}

/// The dedupe key for intake.
///
/// Intake is idempotent per external message identity, so a redelivered webhook
/// opens no second ticket.
pub fn intake_dedupe_key(channel: &str, external_id: &str) -> String {
    format!("{channel}:{external_id}")
}

/// The state a gated action parks into.
///
/// A park is a state the record actually reaches, not a flag: the ticket is
/// visibly waiting for a decision and cannot be advanced by the agent that
/// asked.
pub fn parked_state() -> TicketState {
    TicketState::AwaitingApproval
}

/// The state a ticket returns to when an approval is applied or denied.
pub fn state_after_approval(applied: bool) -> TicketState {
    if applied {
        TicketState::InProgress
    } else {
        // A denial leaves the ticket where it was workable, not rejected: the
        // action did not happen, but the ticket is still real.
        TicketState::InProgress
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(d: u32, h: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, d, h, 0, 0).unwrap()
    }

    #[test]
    fn the_lifecycle_refuses_unlisted_transitions() {
        assert!(may_transition(TicketState::New, TicketState::Triaged));
        assert!(!may_transition(TicketState::New, TicketState::Closed));
        assert!(!may_transition(
            TicketState::Closed,
            TicketState::InProgress
        ));
        assert!(may_transition(
            TicketState::Resolved,
            TicketState::InProgress
        ));
    }

    #[test]
    fn no_transition_leaves_a_closed_ticket() {
        for to in [
            TicketState::New,
            TicketState::Triaged,
            TicketState::InProgress,
            TicketState::Resolved,
            TicketState::AwaitingCustomer,
        ] {
            assert!(!may_transition(TicketState::Closed, to), "{to:?}");
            assert!(!may_transition(TicketState::Rejected, to), "{to:?}");
        }
    }

    #[test]
    fn pending_time_is_excluded_from_elapsed() {
        let opened = at(23, 9);
        let now = at(23, 12); // three hours wall clock
        let running = ClockState::running(60); // one hour already folded in
        assert_eq!(effective_elapsed(opened, now, &running).num_minutes(), 120);
    }

    #[test]
    fn an_open_pause_is_excluded_too() {
        let opened = at(23, 9);
        let now = at(23, 12);
        let paused = ClockState::paused(1_800); // thirty minutes so far
        assert_eq!(effective_elapsed(opened, now, &paused).num_minutes(), 150);
    }

    #[test]
    fn folding_a_pause_preserves_the_interval() {
        let total = fold_pending(60, at(23, 9), at(23, 11));
        assert_eq!(total, 60 + 120);
    }

    #[test]
    fn folding_never_decreases_the_total() {
        // A clock skew that makes `now` earlier than `pending_since` must not
        // reduce the accumulated time.
        let total = fold_pending(60, at(23, 11), at(23, 9));
        assert_eq!(total, 60);
    }

    #[test]
    fn the_update_clock_is_anchored_on_agent_contact() {
        let opened = at(20, 9);
        let contact = at(22, 15);
        assert_eq!(update_clock_anchor(opened, None, Some(contact)), contact);
        // With no contact, the reopen instant is the anchor.
        let reopened = at(21, 8);
        assert_eq!(update_clock_anchor(opened, Some(reopened), None), reopened);
        // With neither, the open instant is.
        assert_eq!(update_clock_anchor(opened, None, None), opened);
    }

    #[test]
    fn a_reopen_clears_passed_flags_but_keeps_the_response_verdict() {
        let (_baseline, flags) = baseline_after_reopen(
            at(23, 10),
            ClockFlags {
                tto_passed: true,
                ttu_passed: true,
                ttr_passed: true,
            },
        );
        assert!(
            flags.tto_passed,
            "a reopen does not un-answer the response promise"
        );
        assert!(!flags.ttu_passed);
        assert!(!flags.ttr_passed);
    }

    #[test]
    fn next_escalation_ignores_stopped_clocks() {
        let response = at(23, 10);
        let update = at(23, 11);
        let resolve = at(23, 17);
        // Unanswered and unresolved: the response instant is the earliest.
        assert_eq!(
            next_escalation(Some(response), Some(update), Some(resolve), None, None),
            Some(response)
        );
        // Answered: the response instant drops out.
        assert_eq!(
            next_escalation(
                Some(response),
                Some(update),
                Some(resolve),
                Some(at(23, 9)),
                None
            ),
            Some(update)
        );
        // Resolved too: only the update clock remains.
        assert_eq!(
            next_escalation(
                Some(response),
                Some(update),
                Some(resolve),
                Some(at(23, 9)),
                Some(at(23, 16))
            ),
            Some(update)
        );
    }

    #[test]
    fn next_escalation_is_none_when_every_clock_is_stopped_or_absent() {
        assert_eq!(next_escalation(None, None, None, None, None), None);
    }

    #[test]
    fn an_exempt_state_never_escalates() {
        let past = at(23, 9);
        let now = at(23, 12);
        assert!(!should_escalate(Some(past), now, true));
        assert!(should_escalate(Some(past), now, false));
    }

    #[test]
    fn escalation_fires_at_the_escalation_instant_not_the_due_instant() {
        let now = at(23, 11);
        assert!(!should_escalate(Some(at(23, 12)), now, false));
        assert!(should_escalate(Some(at(23, 11)), now, false));
    }

    #[test]
    fn a_priority_boost_is_one_step_and_never_below_one() {
        assert_eq!(boost_priority(3), 2);
        assert_eq!(boost_priority(2), 1);
        assert_eq!(boost_priority(1), 1);
    }

    #[test]
    fn the_dedupe_key_is_channel_scoped() {
        assert_eq!(intake_dedupe_key("email", "msg-1"), "email:msg-1");
        assert_ne!(
            intake_dedupe_key("email", "msg-1"),
            intake_dedupe_key("slack", "msg-1")
        );
    }

    #[test]
    fn a_park_is_a_reachable_state() {
        assert_eq!(parked_state(), TicketState::AwaitingApproval);
        assert!(TicketState::InProgress.may_move_to(parked_state()));
        assert!(parked_state().may_move_to(TicketState::Resolved));
    }

    #[test]
    fn applying_or_denying_an_approval_leaves_the_ticket_workable() {
        assert_eq!(state_after_approval(true), TicketState::InProgress);
        assert_eq!(state_after_approval(false), TicketState::InProgress);
    }
}

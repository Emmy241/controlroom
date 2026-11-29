# ADR-001: No scheduler or background worker

Status: Accepted (M0). Date: 2026-11-29.

## Context

Several ControlRoom states depend on time:

* evidence freshness (`current`, `due soon`, `expired`);
* overdue remediation actions;
* expired risk acceptances;
* expired assessments.

A scheduler (Celery/Redis or cron) could update these states as stored flags. That adds services, a broker, and a window in which a stored flag is wrong: an acceptance that expired at 09:00 still reads "approved" until the job runs.

## Decision

* There is no scheduler, queue or worker. Every time-dependent state is **computed at read time** from stored dates against `now()`, in the workspace timezone.
* The domain functions take an injected clock, so tests can pin a moment and check behaviour at day boundaries.
* No stored column holds a derived state such as "expired" or "overdue".

## Consequences

* A time-dependent state is never stale, and reports always agree with the UI.
* Notifications (e-mail, reminders) are out of scope. They would be the trigger to revisit this decision.
* List queries that filter on derived state express the rule in SQL (for example `review_by < :today`). One pure function per rule is the source of truth, and both paths are tested against it.

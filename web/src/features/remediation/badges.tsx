import type { AcceptanceState, Remediation, RemediationStatus } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

export const REMEDIATION_STATUSES: Record<RemediationStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  ready_for_validation: "Ready for validation",
  closed: "Closed (validated)",
  cancelled: "Cancelled",
};

export const MOVE_LABELS: Partial<Record<RemediationStatus, string>> = {
  open: "Reopen",
  in_progress: "Start work",
  ready_for_validation: "Ready for validation",
  cancelled: "Cancel action",
};

/** Status and overdue state, always in text (overdue is derived by the server). */
export function RemediationState({ item }: { item: Remediation }) {
  const tone = item.status === "closed" ? "success" : "neutral";
  return (
    <span className="inline-flex flex-wrap gap-1">
      <StatusBadge tone={tone} label={REMEDIATION_STATUSES[item.status]} />
      {item.overdue && (
        <StatusBadge
          tone="danger"
          label={`Overdue ${item.days_overdue === 1 ? "1 day" : `${String(item.days_overdue)} days`}`}
        />
      )}
    </span>
  );
}

const ACCEPTANCE: Record<
  AcceptanceState | "none",
  { tone: "success" | "danger" | "neutral"; label: string }
> = {
  active: { tone: "success", label: "Accepted" },
  requested: { tone: "neutral", label: "Acceptance requested" },
  expired: { tone: "danger", label: "Acceptance expired" },
  superseded: { tone: "danger", label: "Acceptance superseded (re-rated)" },
  revoked: { tone: "neutral", label: "Acceptance revoked" },
  rejected: { tone: "neutral", label: "Acceptance rejected" },
  withdrawn: { tone: "neutral", label: "Request withdrawn" },
  none: { tone: "neutral", label: "Not accepted" },
};

export function AcceptanceBadge({ state }: { state: AcceptanceState | "none" }) {
  const { tone, label } = ACCEPTANCE[state];
  return <StatusBadge tone={tone} label={label} />;
}

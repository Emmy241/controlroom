import type {
  AssessmentBrief,
  AssessmentStatus,
  Conclusion,
  Effectiveness,
  TestResult,
} from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

export const CONCLUSIONS: Record<Conclusion, string> = {
  not_tested: "Not tested",
  ineffective: "Ineffective",
  partially_effective: "Partially effective",
  effective: "Effective",
};

export const RESULTS: Record<TestResult, string> = {
  pass: "Pass",
  pass_with_exceptions: "Pass with exceptions",
  fail: "Fail",
  not_performed: "Not performed",
};

export const STATUSES: Record<AssessmentStatus, string> = {
  planned: "Planned",
  in_progress: "In progress",
  concluded: "Concluded",
};

function tone(state: Conclusion): "success" | "danger" | "neutral" {
  if (state === "effective") return "success";
  if (state === "ineffective") return "danger";
  return "neutral";
}

/**
 * A control's current effectiveness, derived by the server (ADR-005). The text is the
 * server's label, so "Not tested" can never be shown as effective, here or anywhere else.
 */
export function EffectivenessBadge({ effectiveness }: { effectiveness: Effectiveness }) {
  return <StatusBadge tone={tone(effectiveness.state)} label={effectiveness.label} />;
}

/** One recorded conclusion (design or operating) of an assessment. */
export function ConclusionBadge({
  kind,
  value,
  withExceptions = false,
}: {
  kind: "Design" | "Operating";
  value: Conclusion;
  withExceptions?: boolean;
}) {
  const text =
    value === "effective" && withExceptions ? "Effective, with exceptions" : CONCLUSIONS[value];
  return <StatusBadge tone={tone(value)} label={`${kind}: ${text}`} />;
}

export function AssessmentState({ a }: { a: AssessmentBrief }) {
  return (
    <span className="inline-flex flex-wrap gap-1">
      <StatusBadge tone="neutral" label={STATUSES[a.status]} />
      {a.status === "concluded" && a.expired && <StatusBadge tone="danger" label="Expired" />}
      {a.integrity === "integrity_failed" && (
        <StatusBadge tone="danger" label="Evidence integrity check failed" />
      )}
    </span>
  );
}

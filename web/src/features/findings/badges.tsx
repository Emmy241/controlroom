import type { FindingStatus, ToolSeverity } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

const STATUS: Record<FindingStatus, { tone: "success" | "danger" | "neutral"; label: string }> = {
  open: { tone: "danger", label: "Open in source" },
  resolved: { tone: "success", label: "Resolved in source" },
  not_retested: { tone: "neutral", label: "Not re-tested" },
};

/** What the tool last said. "Resolved" means re-tested and passing; nothing else. */
export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const { tone, label } = STATUS[status];
  return <StatusBadge tone={tone} label={label} />;
}

/** The tool's severity, labelled as such so it is never read as a risk rating. */
export function SeverityText({ severity }: { severity: ToolSeverity }) {
  return <span className="text-xs text-muted">tool severity: {severity}</span>;
}

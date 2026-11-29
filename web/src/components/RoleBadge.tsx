import type { WorkspaceRole } from "../api/client";

const describe: Record<WorkspaceRole, string> = {
  owner: "Owner",
  assessor: "Assessor",
  contributor: "Contributor",
  viewer: "Viewer",
};

export const ROLE_HELP: Record<WorkspaceRole, string> = {
  viewer:
    "Reads the register, controls, assessments and reports. Restricted evidence: metadata only.",
  contributor:
    "Everything a viewer can, plus maintaining assets, risks, controls, ratings, evidence and actions.",
  assessor:
    "Everything a contributor can, plus assessing controls, recording tests and validating remediation.",
  owner:
    "Everything, including risk acceptance decisions, the matrix, members, the audit trail and deleting data.",
};

export function RoleBadge({ role }: { role: WorkspaceRole }) {
  return (
    <span className="inline-flex rounded-sm border border-border bg-surface-muted px-2 py-0.5 text-xs font-medium">
      {describe[role]}
    </span>
  );
}

export function roleLabel(role: WorkspaceRole): string {
  return describe[role];
}

export function DemoBadge() {
  return (
    <span className="inline-flex rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
      Demo data
    </span>
  );
}

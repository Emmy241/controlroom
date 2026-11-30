import type { Workspace } from "../../api/client";
import { Section, WithWorkspace } from "../register/shared";

const REPORTS = [
  {
    id: "report-executive",
    title: "Executive report",
    description:
      "Scope, counts, top risks, unsupported reductions, control effectiveness (including not " +
      "tested), overdue actions, stale evidence and limitations.",
    downloads: [
      ["Markdown", "reports/executive?format=markdown"],
      ["JSON", "reports/executive"],
    ],
  },
  {
    id: "report-register",
    title: "Risk register",
    description:
      "Every risk in scope with its ordinal ratings (never a multiplied score), reduction " +
      "support, acceptance state, linked controls' current effectiveness and actions.",
    downloads: [["CSV", "reports/risk-register.csv"]],
  },
  {
    id: "report-freshness",
    title: "Evidence freshness",
    description:
      "Every evidence item with its source, owner, dates, freshness, confidentiality and " +
      "integrity state. No file content or filenames are included.",
    downloads: [["CSV", "reports/evidence-freshness.csv"]],
  },
] as const;

export function ReportsPage() {
  return <WithWorkspace>{(w) => <Reports workspace={w} />}</WithWorkspace>;
}

function Reports({ workspace }: { workspace: Workspace }) {
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Reports</h1>
      <p className="mt-1 text-sm text-muted">
        Each export is built now from the workspace's records and recorded in the audit trail. Text
        from records is escaped, and spreadsheet formulas are neutralised. Reports are not a
        certification, audit opinion or statement of compliance.
      </p>
      {REPORTS.map((r) => (
        <Section key={r.id} id={r.id} title={r.title}>
          <p className="text-sm">{r.description}</p>
          <div className="mt-3 flex flex-wrap gap-3">
            {r.downloads.map(([label, path]) => (
              <a
                key={label}
                href={`/api/workspaces/${workspace.id}/${path}`}
                className="rounded-sm border border-border px-3 py-1.5 text-sm underline"
                download
              >
                Download {label}
              </a>
            ))}
          </div>
        </Section>
      ))}
    </>
  );
}

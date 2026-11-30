import { Link } from "react-router";
import type { FindingBrief } from "../../api/client";
import { Section } from "../register/shared";
import { FindingStatusBadge } from "./badges";

/** Imported findings linked to a risk or an asset (M8). */
export function FindingsSection({ findings }: { findings: FindingBrief[] }) {
  return (
    <Section id="linked-findings" title={`Imported findings (${String(findings.length)})`}>
      {findings.length === 0 ? (
        <p className="text-sm text-muted">
          No imported finding is linked here.{" "}
          <Link to="/settings/imports" className="underline">
            Imports and findings
          </Link>
        </p>
      ) : (
        <ul className="space-y-1 text-sm">
          {findings.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-2">
              <Link to={`/findings/${f.id}`} className="underline">
                <span className="font-mono text-xs">{f.ref}</span> {f.title}
              </Link>
              <span className="text-xs text-muted">{f.source_tool}</span>
              <FindingStatusBadge status={f.status_in_source} />
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

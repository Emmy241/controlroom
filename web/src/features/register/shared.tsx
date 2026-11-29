import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { ApiError, type Member, type Owner, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { NoWorkspace } from "../settings/SettingsPage";
import { can, useWorkspace } from "../workspaces/WorkspaceProvider";

export const LABELS: Record<string, Record<string, string>> = {
  kind: {
    business_service: "Business service",
    application: "Application",
    data_store: "Data store",
    infrastructure: "Infrastructure",
    third_party: "Third party",
  },
  classification: {
    public: "Public",
    internal: "Internal",
    confidential: "Confidential",
    restricted: "Restricted",
  },
  treatment: { mitigate: "Mitigate", accept: "Accept", transfer: "Transfer", avoid: "Avoid" },
  riskStatus: { draft: "Draft", open: "Open", accepted: "Accepted", closed: "Closed" },
  controlType: { preventive: "Preventive", detective: "Detective", corrective: "Corrective" },
  nature: { manual: "Manual", automated: "Automated", hybrid: "Hybrid" },
  frequency: {
    continuous: "Continuous",
    per_event: "Per event",
    daily: "Daily",
    weekly: "Weekly",
    monthly: "Monthly",
    quarterly: "Quarterly",
    annually: "Annually",
  },
  controlStatus: { active: "Active", retired: "Retired" },
};

export const CRITICALITY: Record<number, string> = {
  1: "1 · Minimal",
  2: "2 · Minor",
  3: "3 · Moderate",
  4: "4 · Major",
  5: "5 · Critical",
};

export function label(group: keyof typeof LABELS, value: string): string {
  return LABELS[group]?.[value] ?? value;
}

/** Renders the page for the current workspace once it is known. */
export function WithWorkspace({ children }: { children: (workspace: Workspace) => ReactNode }) {
  const { workspaces, current } = useWorkspace();
  if (workspaces.kind === "loading") return <LoadingRows label="Loading workspace" />;
  if (workspaces.kind === "error") return <ErrorState error={workspaces.error} />;
  if (!current) return <NoWorkspace />;
  return <>{children(current)}</>;
}

export function canEdit(workspace: Workspace): boolean {
  return can(workspace, "records.edit");
}

export function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.detail;
  return "The API could not be reached.";
}

/** Runs an action, captures its error for display, and reports success. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function run(action: () => Promise<unknown>): Promise<boolean> {
    setBusy(true);
    setError(null);
    try {
      await action();
      return true;
    } catch (err) {
      setError(errorText(err));
      return false;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, run, clear: () => setError(null) };
}

const inputClass = "mt-1 block w-full rounded-sm border border-border bg-surface px-3 py-2 text-sm";

export function SelectField({
  label: text,
  value,
  onChange,
  options,
  required = false,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: [string, string][];
  required?: boolean;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium">
        {text}
        {required && <span className="text-muted"> (required)</span>}
      </label>
      <select
        id={id}
        value={value}
        required={required}
        onChange={(e) => onChange(e.target.value)}
        className={inputClass}
      >
        {!required && <option value="">Any</option>}
        {required && value === "" && (
          <option value="" disabled>
            Choose…
          </option>
        )}
        {options.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
    </div>
  );
}

export function TextAreaField({
  label: text,
  value,
  onChange,
  required = false,
  maxLength = 4000,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  required?: boolean;
  maxLength?: number;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium">
        {text}
        {required && <span className="text-muted"> (required)</span>}
      </label>
      <textarea
        id={id}
        value={value}
        required={required}
        maxLength={maxLength}
        rows={3}
        onChange={(e) => onChange(e.target.value)}
        className={inputClass}
      />
    </div>
  );
}

export function DateField({
  label: text,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium">
        {text} <span className="text-muted">(required)</span>
      </label>
      <input
        id={id}
        type="date"
        required
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={inputClass}
      />
    </div>
  );
}

/** Owners must be workspace members; the picker only offers members. */
export function OwnerSelect({
  workspace,
  value,
  onChange,
}: {
  workspace: Workspace;
  value: string;
  onChange: (value: string) => void;
}) {
  const [members] = useResource<Member[]>(`/api/workspaces/${workspace.id}/members`);
  if (members.kind !== "ok") return <LoadingRows label="Loading members" rows={1} />;
  return (
    <SelectField
      label="Owner"
      required
      value={value}
      onChange={onChange}
      options={members.data.map((m) => [m.user_id, m.display_name])}
    />
  );
}

export function OwnerName({ owner }: { owner: Owner }) {
  return (
    <span>
      {owner.display_name}
      {!owner.is_member && <span className="text-xs text-warning"> (no longer a member)</span>}
    </span>
  );
}

export function ArchivedBadge() {
  return (
    <span className="ml-2 rounded-sm border border-border bg-surface-muted px-1.5 py-0.5 text-xs text-muted">
      Archived
    </span>
  );
}

export function Pagination({
  total,
  limit,
  offset,
  onChange,
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}) {
  if (total <= limit) return <p className="mt-2 text-xs text-muted">{total} shown</p>;
  const end = Math.min(offset + limit, total);
  return (
    <nav aria-label="Pagination" className="mt-2 flex items-center gap-3 text-sm">
      <Button
        variant="secondary"
        disabled={offset === 0}
        onClick={() => onChange(Math.max(0, offset - limit))}
      >
        Previous
      </Button>
      <span className="text-muted">
        {offset + 1}–{end} of {total}
      </span>
      <Button variant="secondary" disabled={end >= total} onClick={() => onChange(offset + limit)}>
        Next
      </Button>
    </nav>
  );
}

/** ADR-009: shown wherever a framework mapping appears. */
export function MappingDisclaimer({ text }: { text: string }) {
  return (
    <p className="rounded-sm border border-info/30 bg-info/5 px-3 py-2 text-xs text-info">
      <span aria-hidden="true">ⓘ </span>
      {text}
    </p>
  );
}

export function RefLink({ to, refId, text }: { to: string; refId: string; text: string }) {
  return (
    <Link to={to} className="underline">
      <span className="font-mono text-xs">{refId}</span> {text}
    </Link>
  );
}

export function FormError({ error }: { error: string | null }) {
  return error ? <Alert tone="danger">{error}</Alert> : null;
}

export function Section({
  id,
  title,
  children,
}: {
  id: string;
  title: string;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby={id} className="mt-6 rounded-md border border-border bg-surface p-5">
      <h2 id={id} className="text-base font-semibold">
        {title}
      </h2>
      <div className="mt-3">{children}</div>
    </section>
  );
}

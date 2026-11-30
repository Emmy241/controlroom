import { useId, useState } from "react";
import { Link, useSearchParams } from "react-router";
import {
  api,
  formatTimestamp,
  type Finding,
  type FindingImport,
  type ImportPreview,
  type Page,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import {
  canEdit,
  errorText,
  FormError,
  Section,
  SelectField,
  WithWorkspace,
} from "../register/shared";
import { FindingStatusBadge, SeverityText } from "./badges";

const CATEGORY_LABELS: Record<string, string> = {
  new: "New",
  updated: "Updated",
  unchanged: "Unchanged",
  resolved: "Resolved in source",
  not_retested: "Not re-tested",
  ignored: "Ignored (never seen open)",
};

export function ImportsPage() {
  return <WithWorkspace>{(w) => <Imports key={w.id} workspace={w} />}</WithWorkspace>;
}

function Imports({ workspace }: { workspace: Workspace }) {
  const base = `/api/workspaces/${workspace.id}` as const;
  const [history, reloadHistory] = useResource<FindingImport[]>(`${base}/imports`);
  const [version, setVersion] = useState(0);
  return (
    <>
      <Link to="/settings" className="text-sm underline">
        ← Settings
      </Link>
      <h1 className="mt-2 text-2xl font-semibold tracking-tight sm:text-3xl">Imports</h1>
      <p className="mt-1 text-sm text-muted">
        Findings from APIShield, AgentGuard or CloudScope (finding-exchange v1, or an APIShield
        report.json 1.0). An import never rates a risk, changes control effectiveness or closes a
        remediation action: a person links each finding to a risk and decides.
      </p>
      {canEdit(workspace) && (
        <Upload
          base={base}
          onImported={() => {
            reloadHistory();
            setVersion((v) => v + 1);
          }}
        />
      )}
      <Section id="import-history" title="Import history">
        {history.kind === "loading" && <LoadingRows label="Loading imports" />}
        {history.kind === "error" && <ErrorState error={history.error} />}
        {history.kind === "ok" && history.data.length === 0 && (
          <p className="text-sm text-muted">Nothing imported yet.</p>
        )}
        {history.kind === "ok" && history.data.length > 0 && (
          <ul className="space-y-2 text-sm" aria-label="Imports">
            {history.data.map((i) => (
              <li key={i.id}>
                <span className="font-mono text-xs">{i.ref}</span> · {i.source_tool} ·{" "}
                {formatTimestamp(i.imported_at)} ·{" "}
                {Object.entries(i.counts)
                  .filter(([, n]) => n > 0)
                  .map(([k, n]) => `${CATEGORY_LABELS[k] ?? k}: ${String(n)}`)
                  .join(", ") || "no changes"}
                <div className="font-mono text-xs text-muted">sha256 {i.file_sha256}</div>
              </li>
            ))}
          </ul>
        )}
      </Section>
      <FindingsList key={version} base={base} />
    </>
  );
}

function Upload({ base, onImported }: { base: `/api/${string}`; onImported: () => void }) {
  const fileId = useId();
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [attach, setAttach] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section id="import-upload" title="Import a findings file">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor={fileId} className="block text-sm font-medium">
            Findings file (JSON, at most 2 MB)
          </label>
          <input
            id={fileId}
            type="file"
            accept=".json,application/json"
            className="mt-1 text-sm"
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
              setPreview(null);
              setDone(null);
            }}
          />
        </div>
        <Button
          variant="secondary"
          disabled={!file || busy}
          onClick={() =>
            void run(async () => {
              if (!file) return;
              setPreview(await api.sendFindings<ImportPreview>(`${base}/imports/preview`, file));
            })
          }
        >
          Preview import
        </Button>
      </div>
      <FormError error={error} />
      {done && (
        <div className="mt-3">
          <Alert tone="success">{done}</Alert>
        </div>
      )}
      {preview && (
        <div
          className="mt-4 rounded-sm border border-border p-3 text-sm"
          aria-label="Import preview"
          role="region"
        >
          <p>
            <strong>{preview.tool}</strong> · {preview.input_format} · run{" "}
            <span className="font-mono text-xs">{preview.run_id}</span>
            {preview.is_demo && " · demo data"}
          </p>
          <p className="text-xs text-muted">
            Nothing has been imported yet. {preview.findings_in_file} entries in the file.
          </p>
          <dl className="mt-2 grid grid-cols-2 gap-1 sm:grid-cols-3">
            {Object.entries(preview.counts).map(([k, n]) => (
              <div key={k}>
                <dt className="text-xs text-muted">{CATEGORY_LABELS[k] ?? k}</dt>
                <dd>{n}</dd>
              </div>
            ))}
          </dl>
          {preview.samples.new && preview.samples.new.length > 0 && (
            <ul className="mt-2 list-disc pl-5 text-xs">
              {preview.samples.new.map((s) => (
                <li key={s.key}>
                  {s.title} <span className="text-muted">(tool severity {s.severity})</span>
                </li>
              ))}
            </ul>
          )}
          {preview.warnings.length > 0 && (
            <ul className="mt-2 list-disc pl-5 text-xs text-warning">
              {preview.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          )}
          <label className="mt-3 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={attach} onChange={(e) => setAttach(e.target.checked)} />
            Keep the file as evidence (tool report)
          </label>
          <div className="mt-3">
            <Button
              disabled={busy || !file}
              onClick={() =>
                void run(async () => {
                  if (!file) return;
                  const query = new URLSearchParams({
                    confirm_token: preview.confirm_token,
                    attach_evidence: String(attach),
                  });
                  const record = await api.sendFindings<FindingImport>(
                    `${base}/imports?${query.toString()}`,
                    file,
                  );
                  setPreview(null);
                  setDone(`Imported as ${record.ref}.`);
                  onImported();
                })
              }
            >
              Import findings
            </Button>
          </div>
        </div>
      )}
    </Section>
  );
}

const STATUS_OPTIONS: [string, string][] = [
  ["open", "Open"],
  ["resolved", "Resolved in source"],
  ["not_retested", "Not re-tested"],
];

function FindingsList({ base }: { base: `/api/${string}` }) {
  const [params, setParams] = useSearchParams();
  const query = new URLSearchParams({ limit: "200" });
  const statusFilter = params.get("status");
  if (statusFilter) query.set("status", statusFilter);
  const [page] = useResource<Page<Finding>>(`${base}/findings?${query.toString()}`);
  return (
    <Section id="import-findings" title="Imported findings">
      <div className="max-w-xs">
        <SelectField
          label="Status in source"
          value={statusFilter ?? ""}
          onChange={(v) => {
            const next = new URLSearchParams(params);
            if (v) next.set("status", v);
            else next.delete("status");
            setParams(next);
          }}
          options={STATUS_OPTIONS}
        />
      </div>
      {page.kind === "loading" && <LoadingRows label="Loading findings" />}
      {page.kind === "error" && <ErrorState error={page.error} />}
      {page.kind === "ok" && page.data.total === 0 && <EmptyState title="No findings" />}
      {page.kind === "ok" && page.data.total > 0 && (
        <ul className="mt-3 space-y-2 text-sm" aria-label="Findings">
          {page.data.items.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-2">
              <Link to={`/findings/${f.id}`} className="underline">
                <span className="font-mono text-xs">{f.ref}</span> {f.title}
              </Link>
              <FindingStatusBadge status={f.status_in_source} />
              <SeverityText severity={f.severity} />
              <span className="text-xs text-muted">{f.source_tool}</span>
              {f.risk ? (
                <span className="text-xs">→ {f.risk.ref}</span>
              ) : (
                <span className="text-xs text-warning">not linked to a risk</span>
              )}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

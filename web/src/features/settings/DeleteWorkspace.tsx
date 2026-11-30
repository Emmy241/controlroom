import { useState } from "react";
import { useNavigate } from "react-router";
import { api, ApiError, formatTimestamp, type Workspace } from "../../api/client";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { TextField } from "../../components/TextField";
import { formatBytes } from "../evidence/badges";
import { useWorkspace } from "../workspaces/WorkspaceProvider";

export interface WorkspaceDeletionPreview {
  impact: {
    workspace: string;
    slug: string;
    records: Record<string, number>;
    files: number;
    bytes: number;
  };
  confirm_token: string;
  expires_at: string;
  confirm_with: string;
}

/** Plain-language names for the tables the server counts; unknown tables show as-is. */
const RECORD_LABELS: Record<string, string> = {
  workspace_members: "Memberships",
  workspace_counters: "Reference counters",
  assets: "Assets",
  asset_dependencies: "Asset dependencies",
  risks: "Risks",
  risk_assets: "Risk–asset links",
  risk_controls: "Risk–control links",
  risk_field_history: "Risk field history entries",
  risk_ratings: "Risk ratings",
  matrix_versions: "Matrix versions",
  controls: "Controls",
  control_mappings: "Framework mappings",
  evidence: "Evidence items",
  evidence_versions: "Evidence versions",
  evidence_verifications: "Checksum verifications",
  assessments: "Assessments",
  test_records: "Test records",
  test_evidence: "Test–evidence bindings",
  remediation_actions: "Remediation actions",
  remediation_validation_evidence: "Validation evidence links",
  risk_acceptances: "Risk acceptances",
  finding_imports: "Finding imports",
  external_findings: "Imported findings",
};

export function recordLabel(table: string): string {
  return RECORD_LABELS[table] ?? table;
}

/** Owner-only (data.delete). Dry run first: the server lists exactly what goes, issues a
 * 5-minute token bound to that impact, and the name must be typed (ADR-007). */
export function DeleteWorkspace({ workspace }: { workspace: Workspace }) {
  const navigate = useNavigate();
  const { reload } = useWorkspace();
  const [preview, setPreview] = useState<WorkspaceDeletionPreview | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function previewDeletion() {
    setError(null);
    try {
      const result = await api.post<WorkspaceDeletionPreview>(
        `/api/workspaces/${workspace.id}/delete-preview`,
      );
      setTyped("");
      setPreview(result);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not preview the deletion.");
    }
  }

  async function confirmDeletion() {
    if (!preview) return;
    setBusy(true);
    setError(null);
    try {
      await api.delete(`/api/workspaces/${workspace.id}`, {
        confirm_token: preview.confirm_token,
        confirm: typed,
      });
      setPreview(null);
      reload();
      void navigate("/");
    } catch (err) {
      setPreview(null);
      setError(err instanceof ApiError ? err.detail : "Could not delete the workspace.");
    } finally {
      setBusy(false);
    }
  }

  const records = preview ? Object.entries(preview.impact.records) : [];

  return (
    <section
      aria-labelledby="delete-workspace-heading"
      className="mt-8 rounded-md border border-danger/40 bg-surface p-5"
    >
      <h2 id="delete-workspace-heading" className="text-lg font-semibold">
        Delete workspace
      </h2>
      <p className="mt-1 text-sm text-muted">
        Permanently deletes every record and stored evidence file in &ldquo;{workspace.name}
        &rdquo; for all members. The audit trail is kept. Archiving individual records is the
        reversible alternative.
      </p>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      <div className="mt-3">
        <Button variant="danger" onClick={() => void previewDeletion()}>
          Preview deletion
        </Button>
      </div>
      <ConfirmDialog
        open={preview !== null}
        title="Delete this workspace?"
        confirmLabel="Delete workspace"
        busy={busy}
        confirmDisabled={!preview || typed.trim() !== preview.confirm_with}
        onCancel={() => setPreview(null)}
        onConfirm={() => void confirmDeletion()}
      >
        {preview && (
          <>
            <p>
              Everything below is deleted for every member and cannot be recovered. The audit trail,
              including this deletion, is kept.
            </p>
            <dl
              aria-label="What will be deleted"
              className="mt-3 grid grid-cols-[1fr_auto] gap-x-4 gap-y-1"
            >
              {records.map(([table, count]) => (
                <div key={table} className="contents">
                  <dt>{recordLabel(table)}</dt>
                  <dd className="text-right text-ink tabular-nums">{count}</dd>
                </div>
              ))}
              <dt>Stored evidence files</dt>
              <dd className="text-right text-ink tabular-nums">
                {preview.impact.files} ({formatBytes(preview.impact.bytes)})
              </dd>
              <dt>Preview valid until</dt>
              <dd className="text-right text-ink">{formatTimestamp(preview.expires_at)}</dd>
            </dl>
            <p className="mt-3">
              If anything changes before you confirm, the deletion is refused and you preview again.
            </p>
            <div className="mt-3">
              <TextField
                label={`Type ${preview.confirm_with} to confirm`}
                value={typed}
                onChange={setTyped}
              />
            </div>
          </>
        )}
      </ConfirmDialog>
    </section>
  );
}

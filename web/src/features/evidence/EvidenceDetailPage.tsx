import { useId, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  type DeletePreview,
  type EvidenceDetail,
  type EvidenceVersion,
  type Member,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import { can } from "../workspaces/WorkspaceProvider";
import {
  canEdit,
  DateField,
  FormError,
  label,
  OwnerName,
  Section,
  SelectField,
  TextAreaField,
  useAction,
  WithWorkspace,
  LABELS,
} from "../register/shared";
import { formatBytes, FreshnessBadge, IntegrityBadge, SOURCE_KINDS } from "./badges";

const ACCEPT = ".pdf,.png,.jpg,.jpeg,.txt,.csv,.json";
const MAX_BYTES = 10 * 1024 * 1024;

export function EvidenceDetailPage() {
  const { evidenceId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <EvidenceDetailView key={evidenceId} workspace={w} id={evidenceId} />}
    </WithWorkspace>
  );
}

function EvidenceDetailView({ workspace, id }: { workspace: Workspace; id: string }) {
  const url = `/api/workspaces/${workspace.id}/evidence/${id}` as const;
  const [evidence, reload] = useResource<EvidenceDetail>(url);
  const [members] = useResource<Member[]>(`/api/workspaces/${workspace.id}/members`);
  const [editing, setEditing] = useState(false);
  if (evidence.kind === "loading") return <LoadingRows label="Loading evidence" />;
  if (evidence.kind === "error") return <ErrorState error={evidence.error} />;
  const e = evidence.data;
  const editable = canEdit(workspace);
  const names = new Map(
    members.kind === "ok" ? members.data.map((m) => [m.user_id, m.display_name]) : [],
  );
  const who = (userId: string | null) => (userId ? (names.get(userId) ?? "Former member") : "—");

  return (
    <article aria-labelledby="evidence-title">
      <Link to="/evidence" className="text-sm underline">
        ← All evidence
      </Link>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
        <h1 id="evidence-title" className="text-2xl font-semibold tracking-tight">
          <span className="font-mono text-base text-muted">{e.ref}</span> {e.title}
        </h1>
        <div className="flex flex-wrap gap-2">
          {editable && !editing && (
            <Button variant="secondary" onClick={() => setEditing(true)}>
              Edit details
            </Button>
          )}
          {can(workspace, "data.delete") && <DeleteEvidence url={url} evidence={e} />}
        </div>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <FreshnessBadge state={e.freshness} days={e.days_to_review} />
        {e.current_version_no !== null && <IntegrityBadge state={e.integrity} />}
        <span className="rounded-sm border border-border px-2 py-0.5 text-xs">
          {label("classification", e.confidentiality)}
        </span>
      </div>
      {e.integrity === "integrity_failed" && (
        <Alert tone="danger" className="mt-3">
          The stored file no longer matches the checksum taken at upload. Do not rely on this
          evidence until the difference is explained.
        </Alert>
      )}
      {e.confidentiality === "restricted" && !e.can_download_files && (
        <Alert tone="info" className="mt-3">
          Restricted evidence: assessors and owners can download the files. You can see the metadata
          only.
        </Alert>
      )}
      {editing ? (
        <EditEvidence
          workspace={workspace}
          url={url}
          evidence={e}
          onDone={() => {
            setEditing(false);
            reload();
          }}
        />
      ) : (
        <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-muted">Source</dt>
          <dd>
            {e.source} <span className="text-muted">· {SOURCE_KINDS[e.source_kind]}</span>
          </dd>
          <dt className="text-muted">Owner</dt>
          <dd>
            <OwnerName owner={e.owner} />
          </dd>
          <dt className="text-muted">Collected on</dt>
          <dd>{e.collected_at}</dd>
          <dt className="text-muted">Review by</dt>
          <dd>
            {e.review_by}{" "}
            <span className="text-xs text-muted">(dates are judged in {e.timezone})</span>
          </dd>
          {e.description && (
            <>
              <dt className="text-muted">Description</dt>
              <dd className="whitespace-pre-wrap">{e.description}</dd>
            </>
          )}
        </dl>
      )}

      <Section id="evidence-versions" title={`Versions (${String(e.versions.length)})`}>
        <p className="mb-3 text-xs text-muted">{e.integrity_note}</p>
        {e.versions.length === 0 ? (
          <p className="text-sm text-muted">No file or attestation has been added yet.</p>
        ) : (
          <ol aria-label="Evidence versions" className="space-y-3">
            {e.versions.map((v, index) => (
              <VersionItem
                key={v.id}
                url={url}
                version={v}
                current={index === 0}
                uploader={who(v.uploaded_by)}
                canVerify={editable}
                onVerified={reload}
              />
            ))}
          </ol>
        )}
        {editable && <AddVersion url={url} onAdded={reload} />}
      </Section>

      <Section id="evidence-verifications" title="Checksum verification history">
        {e.verifications.length === 0 ? (
          <p className="text-sm text-muted">No verification has been run yet.</p>
        ) : (
          <ul aria-label="Verification history" className="space-y-1 text-sm">
            {e.verifications.map((r) => (
              <li key={r.id}>
                <span className="font-medium">
                  {r.result === "match"
                    ? "✓ Match"
                    : r.result === "mismatch"
                      ? "✕ Mismatch"
                      : "✕ File missing"}
                </span>{" "}
                on v{r.version_no} · {formatTimestamp(r.verified_at)} · {who(r.actor_user_id)}
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="evidence-used-by" title="Relied on by tests">
        {e.used_by.length === 0 ? (
          <p className="text-sm text-muted">No test record is bound to this evidence.</p>
        ) : (
          <>
            <ul aria-label="Tests relying on this evidence" className="space-y-1 text-sm">
              {e.used_by.map((u) => (
                <li key={`${u.test_ref}-${String(u.version_no)}`}>
                  <Link to={`/assessments/${u.assessment_id}`} className="underline">
                    <span className="font-mono text-xs">{u.assessment_ref}</span>
                  </Link>{" "}
                  · test <span className="font-mono text-xs">{u.test_ref}</span> · v{u.version_no}{" "}
                  <span className="text-xs text-muted">
                    ({u.assessment_status.replace("_", " ")})
                  </span>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-xs text-muted">
              Bound versions cannot be deleted. Upload a new version to supersede one.
            </p>
          </>
        )}
      </Section>
    </article>
  );
}

function VersionItem({
  url,
  version: v,
  current,
  uploader,
  canVerify,
  onVerified,
}: {
  url: string;
  version: EvidenceVersion;
  current: boolean;
  uploader: string;
  canVerify: boolean;
  onVerified: () => void;
}) {
  const action = useAction();
  return (
    <li className="rounded-sm border border-border p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold">v{v.version_no}</span>
          {current && <span className="text-xs text-muted">(current)</span>}
          <IntegrityBadge state={v.integrity} />
        </div>
        <div className="flex gap-2">
          {v.can_download && (
            <a
              href={`${url}/versions/${v.id}/download`}
              className="rounded-sm border border-border px-3 py-1.5 text-sm underline"
            >
              Download
            </a>
          )}
          {canVerify && v.has_file && (
            <Button
              variant="secondary"
              disabled={action.busy}
              onClick={() =>
                void action
                  .run(() => api.post(`${url}/versions/${v.id}/verify` as `/api/${string}`))
                  .then((ok) => ok && onVerified())
              }
            >
              {action.busy ? "Verifying…" : "Verify checksum"}
            </Button>
          )}
        </div>
      </div>
      {v.has_file ? (
        <dl className="mt-2 grid gap-x-4 gap-y-1 text-xs sm:grid-cols-[7rem_1fr]">
          <dt className="text-muted">File</dt>
          <dd>
            {v.original_filename ?? <span className="text-muted">(name hidden: restricted)</span>}
          </dd>
          <dt className="text-muted">Type · size</dt>
          <dd>
            {v.media_type} · {formatBytes(v.size_bytes ?? 0)}
          </dd>
          <dt className="text-muted">SHA-256</dt>
          <dd className="break-all font-mono">{v.sha256}</dd>
          <dt className="text-muted">Uploaded</dt>
          <dd>
            {formatTimestamp(v.uploaded_at)} · {uploader}
          </dd>
        </dl>
      ) : (
        <p className="mt-2 whitespace-pre-wrap text-xs">
          <span className="text-muted">Metadata only (no file): </span>
          {v.note}
          <span className="text-muted">
            {" "}
            · {formatTimestamp(v.uploaded_at)} · {uploader}
          </span>
        </p>
      )}
      <FormError error={action.error} />
    </li>
  );
}

function AddVersion({ url, onAdded }: { url: string; onAdded: () => void }) {
  const fileId = useId();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<"file" | "note">("file");
  const [note, setNote] = useState("");
  const { busy, error, run } = useAction();
  const tooBig = file !== null && file.size > MAX_BYTES;

  async function submit(e: FormEvent) {
    e.preventDefault();
    const ok = await run(() =>
      mode === "file" && file
        ? api.upload(`${url}/versions` as `/api/${string}`, file, file.name)
        : api.post(`${url}/versions/metadata-only` as `/api/${string}`, { note }),
    );
    if (ok) {
      setFile(null);
      setNote("");
      if (input.current) input.current.value = "";
      onAdded();
    }
  }

  return (
    <form
      aria-label="Add a version"
      onSubmit={(e) => void submit(e)}
      className="mt-4 space-y-3 border-t border-border pt-4"
    >
      <fieldset className="flex flex-wrap gap-4 text-sm">
        <legend className="sr-only">Version type</legend>
        <label className="flex items-center gap-2">
          <input type="radio" checked={mode === "file"} onChange={() => setMode("file")} />
          Upload a file
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" checked={mode === "note"} onChange={() => setMode("note")} />
          Metadata only (no file)
        </label>
      </fieldset>
      {mode === "file" ? (
        <div>
          <label htmlFor={fileId} className="block text-sm font-medium">
            File <span className="text-muted">(PDF, PNG, JPEG, TXT, CSV or JSON; up to 10 MB)</span>
          </label>
          <input
            id={fileId}
            ref={input}
            type="file"
            accept={ACCEPT}
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="mt-1 block text-sm"
          />
          {tooBig && <Alert tone="warning">This file is larger than the 10 MB limit.</Alert>}
        </div>
      ) : (
        <TextAreaField
          label="What was inspected, where and by whom (at least 20 characters)"
          required
          value={note}
          onChange={setNote}
        />
      )}
      <p className="text-xs text-muted">
        A new version never replaces an earlier one: every version keeps its checksum and stays in
        the history.
      </p>
      <Button
        type="submit"
        disabled={busy || (mode === "file" ? !file || tooBig : note.trim().length < 20)}
      >
        {busy ? "Adding…" : "Add version"}
      </Button>
      <FormError error={error} />
    </form>
  );
}

function EditEvidence({
  workspace,
  url,
  evidence,
  onDone,
}: {
  workspace: Workspace;
  url: `/api/${string}`;
  evidence: EvidenceDetail;
  onDone: () => void;
}) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({
    title: evidence.title,
    source: evidence.source,
    description: evidence.description,
    review_by: evidence.review_by,
    confidentiality: evidence.confidentiality as string,
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));
  const lowering =
    evidence.confidentiality === "restricted" && form.confidentiality !== "restricted";
  const blocked = lowering && !can(workspace, "evidence.restricted_read");

  async function submit(e: FormEvent) {
    e.preventDefault();
    const changes = Object.fromEntries(
      Object.entries(form).filter(
        ([k, v]) => v !== (evidence as unknown as Record<string, string>)[k],
      ),
    );
    if (Object.keys(changes).length === 0) return onDone();
    if (await run(() => api.patch(url, changes))) onDone();
  }

  return (
    <form
      aria-label="Edit evidence"
      onSubmit={(e) => void submit(e)}
      className="mt-4 grid gap-3 rounded-md border border-border bg-surface p-5 sm:grid-cols-2"
    >
      <TextField
        label="Title"
        required
        maxLength={200}
        value={form.title}
        onChange={set("title")}
      />
      <TextField
        label="Source"
        required
        maxLength={200}
        value={form.source}
        onChange={set("source")}
      />
      <DateField label="Review by" value={form.review_by} onChange={set("review_by")} />
      <SelectField
        label="Confidentiality"
        required
        value={form.confidentiality}
        onChange={set("confidentiality")}
        options={Object.entries(LABELS.classification ?? {})}
      />
      <div className="sm:col-span-2">
        <TextAreaField label="Description" value={form.description} onChange={set("description")} />
      </div>
      {blocked && (
        <p className="text-xs text-warning sm:col-span-2">
          Only assessors and owners can lower the label of restricted evidence.
        </p>
      )}
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy || blocked}>
          {busy ? "Saving…" : "Save"}
        </Button>
        <Button variant="secondary" onClick={onDone}>
          Cancel
        </Button>
      </div>
      <div className="sm:col-span-2">
        <FormError error={error} />
      </div>
    </form>
  );
}

/** ADR-007: preview (server-computed impact) → typed reference → confirm with the token. */
function DeleteEvidence({ url, evidence }: { url: `/api/${string}`; evidence: EvidenceDetail }) {
  const navigate = useNavigate();
  const typedId = useId();
  const [preview, setPreview] = useState<DeletePreview | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function open() {
    setError(null);
    try {
      setPreview(await api.post<DeletePreview>(`${url}/delete-preview` as `/api/${string}`));
      setTyped("");
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not preview the deletion.");
    }
  }

  async function confirm() {
    if (!preview?.confirm_token) return;
    setBusy(true);
    try {
      await api.delete(url, { confirm_token: preview.confirm_token, confirm: typed });
      navigate("/evidence");
    } catch (err) {
      setPreview(null);
      setError(err instanceof ApiError ? err.detail : "Could not delete the evidence.");
    } finally {
      setBusy(false);
    }
  }

  const impact = preview?.impact ?? {};
  const blocking = preview?.impact.blocking_reasons ?? [];
  return (
    <>
      <Button variant="danger" onClick={() => void open()}>
        Delete…
      </Button>
      {error && <Alert tone="danger">{error}</Alert>}
      <ConfirmDialog
        open={preview !== null}
        title={`Delete ${evidence.ref}?`}
        confirmLabel="Delete permanently"
        busy={busy}
        confirmDisabled={blocking.length > 0 || typed.trim() !== preview?.confirm_with}
        onCancel={() => setPreview(null)}
        onConfirm={() => void confirm()}
      >
        {blocking.length > 0 ? (
          <Alert tone="warning">This evidence cannot be deleted: {blocking.join("; ")}</Alert>
        ) : (
          <>
            <p>
              This permanently deletes {String(impact.versions)} version(s), including{" "}
              {String(impact.files)} stored file(s), and {String(impact.verifications)} verification
              record(s). The audit trail keeps a record of the deletion.
            </p>
            <label htmlFor={typedId} className="mt-3 block font-medium text-ink">
              Type {preview?.confirm_with} to confirm
            </label>
            <input
              id={typedId}
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              className="mt-1 block w-full rounded-sm border border-border px-3 py-2"
            />
          </>
        )}
      </ConfirmDialog>
    </>
  );
}

import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { api, formatTimestamp, type RemediationDetail, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { EvidencePicker, type Bound } from "../assessments/AssessmentDetailPage";
import { canAssess } from "../assessments/AssessmentsPage";
import { IntegrityBadge } from "../evidence/badges";
import {
  canEdit,
  DateField,
  FormError,
  OwnerName,
  OwnerSelect,
  Section,
  TextAreaField,
  useAction,
  WithWorkspace,
} from "../register/shared";
import { MOVE_LABELS, RemediationState } from "./badges";

export function RemediationDetailPage() {
  const { actionId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <RemediationDetailView key={actionId} workspace={w} id={actionId} />}
    </WithWorkspace>
  );
}

function RemediationDetailView({ workspace, id }: { workspace: Workspace; id: string }) {
  const url = `/api/workspaces/${workspace.id}/remediation/${id}` as const;
  const [action, reload] = useResource<RemediationDetail>(url);
  const move = useAction();
  if (action.kind === "loading") return <LoadingRows label="Loading remediation action" />;
  if (action.kind === "error") return <ErrorState error={action.error} />;
  const a = action.data;
  const terminal = a.status === "closed" || a.status === "cancelled";
  const editable = canEdit(workspace) && !terminal;

  return (
    <article aria-labelledby="action-title">
      <Link to="/remediation" className="text-sm underline">
        ← All remediation actions
      </Link>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <h1 id="action-title" className="text-2xl font-semibold tracking-tight">
          <span className="font-mono text-base text-muted">{a.ref}</span> {a.title}
        </h1>
        <RemediationState item={a} />
      </div>
      <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
        {a.description && (
          <>
            <dt className="text-muted">Description</dt>
            <dd className="whitespace-pre-wrap">{a.description}</dd>
          </>
        )}
        {a.risk && (
          <>
            <dt className="text-muted">Risk</dt>
            <dd>
              <Link to={`/risks/${a.risk.id}`} className="underline">
                <span className="font-mono text-xs">{a.risk.ref}</span> {a.risk.title}
              </Link>
            </dd>
          </>
        )}
        {a.control && (
          <>
            <dt className="text-muted">Control</dt>
            <dd>
              <Link to={`/controls/${a.control.id}`} className="underline">
                <span className="font-mono text-xs">{a.control.ref}</span> {a.control.title}
              </Link>
            </dd>
          </>
        )}
        <dt className="text-muted">Owner</dt>
        <dd>
          <OwnerName owner={a.owner} />
        </dd>
        <dt className="text-muted">Due</dt>
        <dd>
          {a.due_date} <span className="text-xs text-muted">({a.timezone})</span>
        </dd>
        {a.validated_at && (
          <>
            <dt className="text-muted">Validated</dt>
            <dd>{formatTimestamp(a.validated_at)}</dd>
          </>
        )}
      </dl>

      {editable && a.allowed_moves.length > 0 && (
        <div className="mt-4 flex flex-wrap gap-2" role="group" aria-label="Change status">
          {a.allowed_moves.map((target) => (
            <Button
              key={target}
              variant="secondary"
              disabled={move.busy}
              onClick={() =>
                void move
                  .run(() => api.post(`${url}/status`, { status: target }))
                  .then((ok) => ok && reload())
              }
            >
              {MOVE_LABELS[target] ?? target}
            </Button>
          ))}
        </div>
      )}
      <div className="mt-2">
        <FormError error={move.error} />
      </div>

      {editable && <EditAction url={url} workspace={workspace} action={a} onSaved={reload} />}

      {a.status === "ready_for_validation" && canAssess(workspace) && (
        <Validate url={url} workspace={workspace} action={a} onDone={reload} />
      )}

      {a.status === "closed" && (
        <Section id="action-validation" title="Validation">
          {a.validation_note && <p className="whitespace-pre-wrap text-sm">{a.validation_note}</p>}
          <ul className="mt-2 space-y-1 text-xs" aria-label="Validation evidence">
            {a.validation_evidence.map((e) => (
              <li key={e.version_id} className="flex flex-wrap items-center gap-2">
                <Link to={`/evidence/${e.evidence_id}`} className="underline">
                  <span className="font-mono">{e.evidence_ref}</span> v{e.version_no}{" "}
                  {e.evidence_title}
                </Link>
                <IntegrityBadge state={e.integrity} />
                {e.sha256_at_binding && (
                  <span className="font-mono text-muted">
                    sha256 {e.sha256_at_binding.slice(0, 16)}…
                  </span>
                )}
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted">A closed action can no longer change.</p>
        </Section>
      )}
    </article>
  );
}

function EditAction({
  url,
  workspace,
  action,
  onSaved,
}: {
  url: `/api/${string}`;
  workspace: Workspace;
  action: RemediationDetail;
  onSaved: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [owner, setOwner] = useState(action.owner.user_id);
  const [due, setDue] = useState(action.due_date);
  const { busy, error, run } = useAction();
  if (!open) {
    return (
      <div className="mt-3">
        <Button variant="secondary" onClick={() => setOpen(true)}>
          Change owner or due date
        </Button>
      </div>
    );
  }
  return (
    <form
      aria-label="Edit action"
      className="mt-3 grid gap-3 rounded-md border border-border p-4 sm:grid-cols-2"
      onSubmit={(e) => {
        e.preventDefault();
        void run(() => api.patch(url, { owner_user_id: owner, due_date: due })).then((ok) => {
          if (ok) {
            setOpen(false);
            onSaved();
          }
        });
      }}
    >
      <OwnerSelect workspace={workspace} value={owner} onChange={setOwner} />
      <DateField label="Due date" value={due} onChange={setDue} />
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy}>
          Save changes
        </Button>
        <Button variant="secondary" type="button" onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
      <div className="sm:col-span-2">
        <FormError error={error} />
      </div>
    </form>
  );
}

function Validate({
  url,
  workspace,
  action,
  onDone,
}: {
  url: `/api/${string}`;
  workspace: Workspace;
  action: RemediationDetail;
  onDone: () => void;
}) {
  const [note, setNote] = useState("");
  const [bound, setBound] = useState<Bound[]>([]);
  const { busy, error, run } = useAction();

  if (action.caller_is_owner) {
    return (
      <Section id="action-validate" title="Validate and close">
        <Alert tone="warning">
          You own this action, so another assessor or owner must validate it.
        </Alert>
      </Section>
    );
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    void run(() =>
      api.post(`${url}/validate`, {
        evidence_version_ids: bound.map((b) => b.versionId),
        validation_note: note,
      }),
    ).then((ok) => ok && onDone());
  }

  return (
    <Section id="action-validate" title="Validate and close">
      <form aria-label="Validate action" onSubmit={submit} className="grid gap-3">
        <p className="text-sm text-muted">
          Closing needs evidence that the fix works. Files are re-verified against their checksum,
          and expired evidence is refused.
        </p>
        <EvidencePicker
          workspace={workspace}
          bound={bound}
          onAdd={(b) => setBound((list) => [...list.filter((x) => x.versionId !== b.versionId), b])}
          onRemove={(vid) => setBound((list) => list.filter((x) => x.versionId !== vid))}
        />
        <TextAreaField
          label="Validation note (at least 20 characters)"
          required
          value={note}
          onChange={setNote}
        />
        <div>
          <Button type="submit" disabled={busy || bound.length === 0}>
            Validate and close
          </Button>
        </div>
        <FormError error={error} />
      </form>
    </Section>
  );
}

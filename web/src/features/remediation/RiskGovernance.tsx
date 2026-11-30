import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import {
  api,
  formatTimestamp,
  type Acceptance,
  type Member,
  type Remediation,
  type RiskDetail,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { LoadingRows } from "../../components/States";
import { useAuth } from "../auth/AuthProvider";
import {
  canEdit,
  DateField,
  FormError,
  OwnerName,
  RefLink,
  Section,
  SelectField,
  TextAreaField,
  useAction,
} from "../register/shared";
import { AcceptanceBadge, RemediationState } from "./badges";

/** Remediation actions linked to a risk or a control. */
export function RemediationList({
  items,
  newLink,
  editable,
}: {
  items: Remediation[];
  newLink: string;
  editable: boolean;
}) {
  return (
    <Section id="linked-remediation" title={`Remediation (${String(items.length)})`}>
      {items.length === 0 ? (
        <p className="text-sm text-muted">No remediation action yet.</p>
      ) : (
        <ul className="space-y-1 text-sm">
          {items.map((a) => (
            <li key={a.id} className="flex flex-wrap items-center gap-2">
              <RefLink to={`/remediation/${a.id}`} refId={a.ref} text={a.title} />
              <span className="text-xs text-muted">due {a.due_date}</span>
              <RemediationState item={a} />
            </li>
          ))}
        </ul>
      )}
      {editable && (
        <Link to={newLink} className="mt-3 inline-block text-sm underline">
          New remediation action
        </Link>
      )}
    </Section>
  );
}

/** The approvals panel: acceptance requests, decisions and their derived state. */
export function RiskAcceptances({
  workspace,
  risk,
  onChange,
}: {
  workspace: Workspace;
  risk: RiskDetail;
  onChange: () => void;
}) {
  const base = `/api/workspaces/${workspace.id}/risks/${risk.id}/acceptances` as const;
  const open = risk.acceptances.some((a) => a.state === "requested");
  const mayRequest = canEdit(workspace) && !risk.archived_at && risk.status !== "closed" && !open;
  return (
    <Section id="risk-acceptance" title="Acceptance and approvals">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <AcceptanceBadge state={risk.acceptance.state} />
        {risk.acceptance.state === "active" && risk.acceptance.expires_on && (
          <span className="text-muted">until {risk.acceptance.expires_on}</span>
        )}
      </div>
      <p className="mt-2 text-xs text-muted">
        An acceptance needs a rationale, an expiry (at most {risk.acceptance_max_days} days) and an
        approver: an owner who is neither the requester nor the risk owner. It binds the residual
        rating, so re-rating the residual supersedes it.
      </p>
      {risk.acceptances.length > 0 && (
        <ol className="mt-3 space-y-3" aria-label="Acceptance history">
          {risk.acceptances.map((a) => (
            <AcceptanceItem key={a.id} base={base} item={a} onChange={onChange} />
          ))}
        </ol>
      )}
      {mayRequest && (
        <RequestForm base={base} workspace={workspace} risk={risk} onDone={onChange} />
      )}
    </Section>
  );
}

function AcceptanceItem({
  base,
  item: a,
  onChange,
}: {
  base: `/api/${string}`;
  item: Acceptance;
  onChange: () => void;
}) {
  const [note, setNote] = useState("");
  const { busy, error, run } = useAction();
  const decide = (decision: "approve" | "reject") =>
    void run(() => api.post(`${base}/${a.id}/decision`, { decision, note: note || null })).then(
      (ok) => ok && onChange(),
    );
  return (
    <li className="rounded-sm border border-border p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs">{a.ref}</span>
        <AcceptanceBadge state={a.state} />
        <span className="text-xs text-muted">expires {a.expires_on}</span>
        {a.bound_band && <span className="text-xs text-muted">· accepted at {a.bound_band}</span>}
      </div>
      <p className="mt-1 whitespace-pre-wrap">{a.rationale}</p>
      <p className="mt-1 text-xs text-muted">
        Requested by <OwnerName owner={a.requested_by} /> · approver{" "}
        <OwnerName owner={a.approver} />
        {a.decided_at && ` · decided ${formatTimestamp(a.decided_at)}`}
      </p>
      {a.decision_note && <p className="text-xs">Decision note: {a.decision_note}</p>}
      {a.revoke_note && <p className="text-xs">Revoked: {a.revoke_note}</p>}
      {a.can_decide && (
        <div className="mt-2 grid gap-2">
          <TextAreaField label="Decision note (optional)" value={note} onChange={setNote} />
          <div className="flex gap-2">
            <Button disabled={busy} onClick={() => decide("approve")}>
              Approve acceptance
            </Button>
            <Button variant="secondary" disabled={busy} onClick={() => decide("reject")}>
              Reject
            </Button>
          </div>
        </div>
      )}
      {a.can_withdraw && (
        <div className="mt-2">
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() =>
              void run(() => api.post(`${base}/${a.id}/withdraw`)).then((ok) => ok && onChange())
            }
          >
            Withdraw request
          </Button>
        </div>
      )}
      {a.can_revoke && (
        <div className="mt-2 grid gap-2">
          <TextAreaField label="Reason for revoking" value={note} onChange={setNote} />
          <div>
            <Button
              variant="secondary"
              disabled={busy || note.trim().length < 10}
              onClick={() =>
                void run(() => api.post(`${base}/${a.id}/revoke`, { note })).then(
                  (ok) => ok && onChange(),
                )
              }
            >
              Revoke acceptance
            </Button>
          </div>
        </div>
      )}
      <FormError error={error} />
    </li>
  );
}

function RequestForm({
  base,
  workspace,
  risk,
  onDone,
}: {
  base: `/api/${string}`;
  workspace: Workspace;
  risk: RiskDetail;
  onDone: () => void;
}) {
  const { state } = useAuth();
  const me = state.status === "authenticated" ? state.user.id : "";
  const [members] = useResource<Member[]>(`/api/workspaces/${workspace.id}/members`);
  const [form, setForm] = useState({ rationale: "", expires_on: "", approver_user_id: "" });
  const [opened, setOpened] = useState(false);
  const { busy, error, run } = useAction();
  const set = (key: keyof typeof form) => (value: string) => setForm({ ...form, [key]: value });

  if (!opened) {
    return (
      <div className="mt-3">
        <Button variant="secondary" onClick={() => setOpened(true)}>
          Request acceptance
        </Button>
      </div>
    );
  }
  if (members.kind !== "ok") return <LoadingRows label="Loading members" rows={1} />;
  const approvers = members.data.filter(
    (m) => m.role === "owner" && m.user_id !== me && m.user_id !== risk.owner.user_id,
  );

  function submit(e: FormEvent) {
    e.preventDefault();
    void run(() => api.post(base, form)).then((ok) => {
      if (ok) {
        setOpened(false);
        onDone();
      }
    });
  }

  return (
    <form
      aria-label="Request acceptance"
      onSubmit={submit}
      className="mt-3 grid gap-3 rounded-md border border-border p-4 sm:grid-cols-2"
    >
      <div className="sm:col-span-2">
        <TextAreaField
          label="Rationale (at least 20 characters)"
          required
          value={form.rationale}
          onChange={set("rationale")}
        />
      </div>
      <DateField label="Expires on" value={form.expires_on} onChange={set("expires_on")} />
      <SelectField
        label="Approver"
        required
        value={form.approver_user_id}
        onChange={set("approver_user_id")}
        options={approvers.map((m) => [m.user_id, m.display_name])}
      />
      {approvers.length === 0 && (
        <p className="text-xs text-warning sm:col-span-2">
          No eligible approver: another owner, other than you and the risk owner, is needed.
        </p>
      )}
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy}>
          Send request
        </Button>
        <Button variant="secondary" type="button" onClick={() => setOpened(false)}>
          Cancel
        </Button>
      </div>
      <div className="sm:col-span-2">
        <FormError error={error} />
      </div>
    </form>
  );
}

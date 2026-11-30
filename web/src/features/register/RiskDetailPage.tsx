import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import {
  api,
  formatTimestamp,
  type Asset,
  type Control,
  type Member,
  type Page,
  type RiskDetail,
  type RiskHistoryEntry,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { EffectivenessBadge } from "../assessments/badges";
import { FindingsSection } from "../findings/FindingsSection";
import { RiskRatings } from "../matrix/RiskRatings";
import { RemediationList, RiskAcceptances } from "../remediation/RiskGovernance";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import {
  ArchivedBadge,
  canEdit,
  DateField,
  FormError,
  LABELS,
  label,
  OwnerName,
  OwnerSelect,
  RefLink,
  Section,
  SelectField,
  useAction,
  WithWorkspace,
} from "./shared";

const FIELD_NAMES: Record<string, string> = {
  owner_user_id: "Owner",
  treatment: "Treatment",
  status: "Status",
  review_date: "Review date",
};

export function RiskDetailPage() {
  const { riskId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <RiskDetailView key={riskId} workspace={w} id={riskId} />}
    </WithWorkspace>
  );
}

function RiskDetailView({ workspace, id }: { workspace: Workspace; id: string }) {
  const url = `/api/workspaces/${workspace.id}/risks/${id}` as const;
  const [risk, reload] = useResource<RiskDetail>(url);
  const [historyVersion, setHistoryVersion] = useState(0);
  const [editing, setEditing] = useState(false);
  const archive = useAction();
  if (risk.kind === "loading") return <LoadingRows label="Loading risk" />;
  if (risk.kind === "error") return <ErrorState error={risk.error} />;
  const r = risk.data;
  const editable = canEdit(workspace);
  const refresh = () => {
    reload();
    setHistoryVersion((v) => v + 1);
  };

  return (
    <article aria-labelledby="risk-title">
      <Link to="/risks" className="text-sm underline">
        ← All risks
      </Link>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
        <h1 id="risk-title" className="text-2xl font-semibold tracking-tight">
          <span className="font-mono text-base text-muted">{r.ref}</span> {r.title}
          {r.archived_at && <ArchivedBadge />}
        </h1>
        {editable && (
          <div className="flex gap-2">
            {!editing && !r.archived_at && (
              <Button variant="secondary" onClick={() => setEditing(true)}>
                Edit
              </Button>
            )}
            <Button
              variant="secondary"
              disabled={archive.busy}
              onClick={() =>
                void archive
                  .run(() => api.post(`${url}/${r.archived_at ? "unarchive" : "archive"}`))
                  .then((ok) => ok && refresh())
              }
            >
              {r.archived_at ? "Unarchive" : "Archive"}
            </Button>
          </div>
        )}
      </div>
      <FormError error={archive.error} />
      {editing ? (
        <RiskEdit
          workspace={workspace}
          risk={r}
          onDone={() => {
            setEditing(false);
            refresh();
          }}
        />
      ) : (
        <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-muted">Status</dt>
          <dd>{label("riskStatus", r.status)}</dd>
          <dt className="text-muted">Treatment</dt>
          <dd>{label("treatment", r.treatment)}</dd>
          <dt className="text-muted">Owner</dt>
          <dd>
            <OwnerName owner={r.owner} />
          </dd>
          <dt className="text-muted">Review by</dt>
          <dd>{r.review_date}</dd>
          <dt className="text-muted">Scenario</dt>
          <dd className="whitespace-pre-wrap">{r.scenario}</dd>
          <dt className="text-muted">Threat</dt>
          <dd className="whitespace-pre-wrap">{r.threat}</dd>
          <dt className="text-muted">Vulnerability</dt>
          <dd className="whitespace-pre-wrap">{r.vulnerability}</dd>
          <dt className="text-muted">Impact</dt>
          <dd className="whitespace-pre-wrap">{r.impact_description}</dd>
        </dl>
      )}
      <RiskRatings
        workspace={workspace}
        risk={r}
        editable={editable && !r.archived_at}
        onChange={refresh}
        refreshKey={historyVersion}
      />
      <Links
        workspace={workspace}
        risk={r}
        editable={editable && !r.archived_at}
        onChange={refresh}
      />
      <FindingsSection findings={r.findings} />
      <RiskAcceptances workspace={workspace} risk={r} onChange={refresh} />
      <RemediationList
        items={r.remediation}
        newLink={`/remediation?risk=${r.id}`}
        editable={editable && !r.archived_at}
      />
      <History workspace={workspace} riskId={r.id} version={historyVersion} />
    </article>
  );
}

function RiskEdit({
  workspace,
  risk,
  onDone,
}: {
  workspace: Workspace;
  risk: RiskDetail;
  onDone: () => void;
}) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({
    title: risk.title,
    status: risk.status as string,
    treatment: risk.treatment as string,
    owner_user_id: risk.owner.user_id,
    review_date: risk.review_date,
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));
  const accepted = risk.status === "accepted";
  async function submit(e: FormEvent) {
    e.preventDefault();
    const { status, ...rest } = form;
    const body = accepted ? rest : { ...rest, status };
    const ok = await run(() => api.patch(`/api/workspaces/${workspace.id}/risks/${risk.id}`, body));
    if (ok) onDone();
  }
  return (
    <form
      aria-label="Edit risk"
      onSubmit={(e) => void submit(e)}
      className="mt-4 grid gap-3 rounded-md border border-border bg-surface p-5 sm:grid-cols-2"
    >
      <div className="sm:col-span-2">
        <TextField
          label="Title"
          required
          maxLength={200}
          value={form.title}
          onChange={set("title")}
        />
      </div>
      {accepted ? (
        <p className="text-sm text-muted">Status: Accepted (changes only through its acceptance)</p>
      ) : (
        <SelectField
          label="Status"
          required
          value={form.status}
          onChange={set("status")}
          options={[
            ["draft", "Draft"],
            ["open", "Open"],
            ["closed", "Closed"],
          ]}
        />
      )}
      <SelectField
        label="Treatment"
        required
        value={form.treatment}
        onChange={set("treatment")}
        options={Object.entries(LABELS.treatment ?? {})}
      />
      <OwnerSelect
        workspace={workspace}
        value={form.owner_user_id}
        onChange={set("owner_user_id")}
      />
      <DateField label="Review by" value={form.review_date} onChange={set("review_date")} />
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save changes"}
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

function Links({
  workspace,
  risk,
  editable,
  onChange,
}: {
  workspace: Workspace;
  risk: RiskDetail;
  editable: boolean;
  onChange: () => void;
}) {
  const base = `/api/workspaces/${workspace.id}/risks/${risk.id}` as const;
  const [assets] = useResource<Page<Asset>>(`/api/workspaces/${workspace.id}/assets?limit=200`);
  const [controls] = useResource<Page<Control>>(
    `/api/workspaces/${workspace.id}/controls?limit=200`,
  );
  const [asset, setAsset] = useState("");
  const [control, setControl] = useState("");
  const [note, setNote] = useState("");
  const { busy, error, run } = useAction();
  const assetChoices =
    assets.kind === "ok"
      ? assets.data.items.filter((a) => !risk.assets.some((l) => l.id === a.id))
      : [];
  const controlChoices =
    controls.kind === "ok"
      ? controls.data.items.filter((c) => !risk.controls.some((l) => l.id === c.id))
      : [];
  const after = (ok: boolean) => {
    if (ok) {
      setAsset("");
      setControl("");
      setNote("");
      onChange();
    }
  };

  return (
    <div className="grid gap-0 sm:grid-cols-2 sm:gap-4">
      <Section id="risk-assets" title={`Assets (${risk.assets.length})`}>
        {risk.assets.length === 0 && <p className="text-sm text-muted">No asset linked yet.</p>}
        <ul className="space-y-1 text-sm">
          {risk.assets.map((a) => (
            <li key={a.id} className="flex items-center gap-2">
              <RefLink to={`/assets/${a.id}`} refId={a.ref} text={a.name} />
              {a.archived && <ArchivedBadge />}
              {editable && (
                <button
                  type="button"
                  className="text-xs underline"
                  aria-label={`Unlink ${a.ref}`}
                  onClick={() => void run(() => api.delete(`${base}/assets/${a.id}`)).then(after)}
                >
                  Unlink
                </button>
              )}
            </li>
          ))}
        </ul>
        {editable && (
          <form
            aria-label="Link asset"
            className="mt-3 flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => api.post(`${base}/assets`, { asset_id: asset })).then(after);
            }}
          >
            <SelectField
              label="Link an asset"
              required
              value={asset}
              onChange={setAsset}
              options={assetChoices.map((a) => [a.id, `${a.ref} ${a.name}`])}
            />
            <Button type="submit" disabled={busy || !asset}>
              Link
            </Button>
          </form>
        )}
      </Section>
      <Section id="risk-controls" title={`Controls (${risk.controls.length})`}>
        {risk.controls.length === 0 && <p className="text-sm text-muted">No control linked yet.</p>}
        <ul className="space-y-1 text-sm">
          {risk.controls.map((c) => (
            <li key={c.id}>
              <div className="flex items-center gap-2">
                <RefLink to={`/controls/${c.id}`} refId={c.ref} text={c.title} />
                {c.archived && <ArchivedBadge />}
                {editable && (
                  <button
                    type="button"
                    className="text-xs underline"
                    aria-label={`Unlink ${c.ref}`}
                    onClick={() =>
                      void run(() => api.delete(`${base}/controls/${c.id}`)).then(after)
                    }
                  >
                    Unlink
                  </button>
                )}
              </div>
              {c.note && <div className="text-xs text-muted">{c.note}</div>}
              <div className="mt-1">
                <EffectivenessBadge effectiveness={c.effectiveness} />
              </div>
            </li>
          ))}
        </ul>
        {editable && (
          <form
            aria-label="Link control"
            className="mt-3 grid gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => api.post(`${base}/controls`, { control_id: control, note })).then(
                after,
              );
            }}
          >
            <SelectField
              label="Link a control"
              required
              value={control}
              onChange={setControl}
              options={controlChoices.map((c) => [c.id, `${c.ref} ${c.title}`])}
            />
            <TextField label="Note" maxLength={500} value={note} onChange={setNote} />
            <div>
              <Button type="submit" disabled={busy || !control}>
                Link
              </Button>
            </div>
          </form>
        )}
      </Section>
      <div className="sm:col-span-2">
        <FormError error={error} />
      </div>
    </div>
  );
}

function History({
  workspace,
  riskId,
  version,
}: {
  workspace: Workspace;
  riskId: string;
  version: number;
}) {
  const [history] = useResource<RiskHistoryEntry[]>(
    `/api/workspaces/${workspace.id}/risks/${riskId}/history?v=${version}`,
  );
  const [members] = useResource<Member[]>(`/api/workspaces/${workspace.id}/members`);
  const names = new Map(
    members.kind === "ok" ? members.data.map((m) => [m.user_id, m.display_name]) : [],
  );
  const show = (field: string, value: string | null) => {
    if (value === null) return "—";
    if (field === "owner_user_id") return names.get(value) ?? "former member";
    if (field === "status") return label("riskStatus", value);
    if (field === "treatment") return label("treatment", value);
    return value;
  };
  return (
    <Section id="risk-history" title="History">
      {history.kind === "loading" && <LoadingRows label="Loading history" rows={1} />}
      {history.kind === "error" && <ErrorState error={history.error} />}
      {history.kind === "ok" && history.data.length === 0 && (
        <p className="text-sm text-muted">
          No changes to owner, treatment, status or review date yet.
        </p>
      )}
      {history.kind === "ok" && history.data.length > 0 && (
        <ol aria-label="Risk history" className="space-y-1 text-sm">
          {history.data.map((h, i) => (
            <li key={i}>
              <span className="text-muted">{formatTimestamp(h.changed_at)}</span> ·{" "}
              {h.actor_user_id ? (names.get(h.actor_user_id) ?? "former member") : "system"} changed{" "}
              {FIELD_NAMES[h.field] ?? h.field}: {show(h.field, h.before)} →{" "}
              {show(h.field, h.after)}
            </li>
          ))}
        </ol>
      )}
    </Section>
  );
}

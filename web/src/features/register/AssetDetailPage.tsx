import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { FindingsSection } from "../findings/FindingsSection";
import { api, type Asset, type AssetDetail, type Page, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import {
  ArchivedBadge,
  canEdit,
  CRITICALITY,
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

export function AssetDetailPage() {
  const { assetId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <AssetDetailView key={assetId} workspace={w} id={assetId} />}
    </WithWorkspace>
  );
}

function AssetDetailView({ workspace, id }: { workspace: Workspace; id: string }) {
  const url = `/api/workspaces/${workspace.id}/assets/${id}` as const;
  const [asset, reload] = useResource<AssetDetail>(url);
  const [editing, setEditing] = useState(false);
  const archive = useAction();
  if (asset.kind === "loading") return <LoadingRows label="Loading asset" />;
  if (asset.kind === "error") return <ErrorState error={asset.error} />;
  const a = asset.data;
  const editable = canEdit(workspace);

  return (
    <article aria-labelledby="asset-title">
      <Link to="/assets" className="text-sm underline">
        ← All assets
      </Link>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
        <h1 id="asset-title" className="text-2xl font-semibold tracking-tight">
          <span className="font-mono text-base text-muted">{a.ref}</span> {a.name}
          {a.archived_at && <ArchivedBadge />}
        </h1>
        {editable && (
          <div className="flex gap-2">
            {!editing && !a.archived_at && (
              <Button variant="secondary" onClick={() => setEditing(true)}>
                Edit
              </Button>
            )}
            <Button
              variant="secondary"
              disabled={archive.busy}
              onClick={() =>
                void archive
                  .run(() => api.post(`${url}/${a.archived_at ? "unarchive" : "archive"}`))
                  .then((ok) => ok && reload())
              }
            >
              {a.archived_at ? "Unarchive" : "Archive"}
            </Button>
          </div>
        )}
      </div>
      <FormError error={archive.error} />
      {editing ? (
        <AssetEdit
          workspace={workspace}
          asset={a}
          onDone={() => {
            setEditing(false);
            reload();
          }}
        />
      ) : (
        <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-muted">Kind</dt>
          <dd>{label("kind", a.kind)}</dd>
          <dt className="text-muted">Classification</dt>
          <dd>{label("classification", a.classification)}</dd>
          <dt className="text-muted">Criticality</dt>
          <dd>{CRITICALITY[a.criticality]}</dd>
          <dt className="text-muted">Owner</dt>
          <dd>
            <OwnerName owner={a.owner} />
          </dd>
          <dt className="text-muted">Description</dt>
          <dd className="whitespace-pre-wrap">{a.description || "—"}</dd>
        </dl>
      )}
      <Dependencies workspace={workspace} asset={a} editable={editable} onChange={reload} />
      <FindingsSection findings={a.findings} />
      <Section id="asset-risks" title={`Risks (${a.risks.length})`}>
        {a.risks.length === 0 ? (
          <p className="text-sm text-muted">No risk is linked to this asset yet.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {a.risks.map((r) => (
              <li key={r.id}>
                <RefLink to={`/risks/${r.id}`} refId={r.ref} text={r.title} />
                {r.archived && <ArchivedBadge />}
              </li>
            ))}
          </ul>
        )}
      </Section>
    </article>
  );
}

function AssetEdit({
  workspace,
  asset,
  onDone,
}: {
  workspace: Workspace;
  asset: AssetDetail;
  onDone: () => void;
}) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({
    name: asset.name,
    kind: asset.kind as string,
    classification: asset.classification as string,
    criticality: String(asset.criticality),
    owner_user_id: asset.owner.user_id,
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));
  async function submit(e: FormEvent) {
    e.preventDefault();
    const ok = await run(() =>
      api.patch(`/api/workspaces/${workspace.id}/assets/${asset.id}`, {
        ...form,
        criticality: Number(form.criticality),
      }),
    );
    if (ok) onDone();
  }
  return (
    <form
      aria-label="Edit asset"
      onSubmit={(e) => void submit(e)}
      className="mt-4 grid gap-3 rounded-md border border-border bg-surface p-5 sm:grid-cols-2"
    >
      <TextField label="Name" required maxLength={160} value={form.name} onChange={set("name")} />
      <SelectField
        label="Kind"
        required
        value={form.kind}
        onChange={set("kind")}
        options={Object.entries(LABELS.kind ?? {})}
      />
      <SelectField
        label="Classification"
        required
        value={form.classification}
        onChange={set("classification")}
        options={Object.entries(LABELS.classification ?? {})}
      />
      <SelectField
        label="Criticality"
        required
        value={form.criticality}
        onChange={set("criticality")}
        options={Object.entries(CRITICALITY)}
      />
      <OwnerSelect
        workspace={workspace}
        value={form.owner_user_id}
        onChange={set("owner_user_id")}
      />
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

function Dependencies({
  workspace,
  asset,
  editable,
  onChange,
}: {
  workspace: Workspace;
  asset: AssetDetail;
  editable: boolean;
  onChange: () => void;
}) {
  const [target, setTarget] = useState("");
  const { busy, error, run } = useAction();
  const [others] = useResource<Page<Asset>>(`/api/workspaces/${workspace.id}/assets?limit=200`);
  const base = `/api/workspaces/${workspace.id}/assets/${asset.id}/dependencies` as const;
  const choices =
    others.kind === "ok"
      ? others.data.items.filter(
          (o) => o.id !== asset.id && !asset.depends_on.some((d) => d.id === o.id),
        )
      : [];
  return (
    <Section id="asset-dependencies" title="Dependencies">
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <h3 className="text-sm font-medium">Depends on</h3>
          {asset.depends_on.length === 0 ? (
            <p className="text-sm text-muted">Nothing recorded.</p>
          ) : (
            <ul className="mt-1 space-y-1 text-sm">
              {asset.depends_on.map((d) => (
                <li key={d.id} className="flex items-center gap-2">
                  <RefLink to={`/assets/${d.id}`} refId={d.ref} text={d.name} />
                  {editable && (
                    <button
                      type="button"
                      className="text-xs underline"
                      aria-label={`Remove dependency on ${d.ref}`}
                      onClick={() =>
                        void run(() => api.delete(`${base}/${d.id}`)).then((ok) => ok && onChange())
                      }
                    >
                      Remove
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h3 className="text-sm font-medium">Depended on by</h3>
          {asset.depended_on_by.length === 0 ? (
            <p className="text-sm text-muted">Nothing recorded.</p>
          ) : (
            <ul className="mt-1 space-y-1 text-sm">
              {asset.depended_on_by.map((d) => (
                <li key={d.id}>
                  <RefLink to={`/assets/${d.id}`} refId={d.ref} text={d.name} />
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      {editable && !asset.archived_at && (
        <form
          aria-label="Add dependency"
          className="mt-3 flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void run(() => api.post(base, { to_asset_id: target })).then((ok) => {
              if (ok) {
                setTarget("");
                onChange();
              }
            });
          }}
        >
          <SelectField
            label="Add a dependency on"
            required
            value={target}
            onChange={setTarget}
            options={choices.map((o) => [o.id, `${o.ref} ${o.name}`])}
          />
          <Button type="submit" disabled={busy || !target}>
            Add
          </Button>
        </form>
      )}
      <div className="mt-2">
        <FormError error={error} />
      </div>
    </Section>
  );
}

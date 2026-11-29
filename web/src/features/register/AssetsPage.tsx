import { useId, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { api, type Asset, type AssetDetail, type Page, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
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
  Pagination,
  RefLink,
  SelectField,
  TextAreaField,
  useAction,
  WithWorkspace,
} from "./shared";

const LIMIT = 25;

export function AssetsPage() {
  return <WithWorkspace>{(w) => <AssetList key={w.id} workspace={w} />}</WithWorkspace>;
}

function AssetList({ workspace }: { workspace: Workspace }) {
  const searchId = useId();
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const query = new URLSearchParams();
  for (const key of [
    "q",
    "kind",
    "classification",
    "criticality",
    "include_archived",
    "sort",
    "direction",
  ]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const offset = Number(params.get("offset") ?? 0);
  query.set("limit", String(LIMIT));
  query.set("offset", String(offset));
  const [page, reload] = useResource<Page<Asset>>(
    `/api/workspaces/${workspace.id}/assets?${query.toString()}`,
  );

  function update(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "offset") next.delete("offset");
    setParams(next);
  }

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Assets</h1>
          <p className="mt-1 text-sm text-muted">
            Business services, applications, data stores, infrastructure and third parties, with
            owner, classification, criticality and dependencies.
          </p>
        </div>
        {canEdit(workspace) && !creating && (
          <Button onClick={() => setCreating(true)}>New asset</Button>
        )}
      </div>
      {creating && (
        <AssetForm workspace={workspace} onCancel={() => setCreating(false)} onSaved={reload} />
      )}
      <div className="mt-4 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor={searchId} className="block text-sm font-medium">
            Search name or reference
          </label>
          <input
            id={searchId}
            type="search"
            defaultValue={params.get("q") ?? ""}
            maxLength={100}
            onKeyDown={(e) => {
              if (e.key === "Enter") update("q", e.currentTarget.value.trim());
            }}
            className="mt-1 rounded-sm border border-border bg-surface px-3 py-2 text-sm"
          />
        </div>
        <SelectField
          label="Kind"
          value={params.get("kind") ?? ""}
          onChange={(v) => update("kind", v)}
          options={Object.entries(LABELS.kind ?? {})}
        />
        <SelectField
          label="Classification"
          value={params.get("classification") ?? ""}
          onChange={(v) => update("classification", v)}
          options={Object.entries(LABELS.classification ?? {})}
        />
        <SelectField
          label="Sort by"
          required
          value={`${params.get("sort") ?? "ref"}:${params.get("direction") ?? "asc"}`}
          onChange={(v) => {
            const [sort = "ref", direction = "asc"] = v.split(":");
            const next = new URLSearchParams(params);
            next.set("sort", sort);
            next.set("direction", direction);
            next.delete("offset");
            setParams(next);
          }}
          options={[
            ["ref:asc", "Reference"],
            ["name:asc", "Name"],
            ["criticality:desc", "Criticality (highest first)"],
            ["updated:desc", "Recently updated"],
          ]}
        />
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={params.get("include_archived") === "true"}
            onChange={(e) => update("include_archived", e.target.checked ? "true" : "")}
          />
          Include archived
        </label>
      </div>
      {page.kind === "loading" && <LoadingRows label="Loading assets" />}
      {page.kind === "error" && <ErrorState error={page.error} />}
      {page.kind === "ok" && page.data.total === 0 && (
        <EmptyState title={params.size ? "No assets match these filters" : "No assets yet"}>
          {params.size ? "Clear the filters to see every asset." : "Create the first asset."}
        </EmptyState>
      )}
      {page.kind === "ok" && page.data.total > 0 && (
        <>
          <div className="mt-4 overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">{page.data.total} assets</caption>
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Asset
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Kind
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Classification
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Criticality
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Owner
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.data.items.map((a) => (
                  <tr key={a.id} className="border-b border-border last:border-0">
                    <td className="px-3 py-2">
                      <RefLink to={`/assets/${a.id}`} refId={a.ref} text={a.name} />
                      {a.archived_at && <ArchivedBadge />}
                    </td>
                    <td className="px-3 py-2">{label("kind", a.kind)}</td>
                    <td className="px-3 py-2">{label("classification", a.classification)}</td>
                    <td className="px-3 py-2">{CRITICALITY[a.criticality]}</td>
                    <td className="px-3 py-2">
                      <OwnerName owner={a.owner} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination
            total={page.data.total}
            limit={LIMIT}
            offset={offset}
            onChange={(o) => update("offset", String(o))}
          />
        </>
      )}
    </>
  );
}

function AssetForm({
  workspace,
  onCancel,
  onSaved,
}: {
  workspace: Workspace;
  onCancel: () => void;
  onSaved: () => void;
}) {
  const navigate = useNavigate();
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({
    kind: "application",
    name: "",
    description: "",
    owner_user_id: "",
    classification: "internal",
    criticality: "3",
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    let created: AssetDetail | null = null;
    const ok = await run(async () => {
      created = await api.post<AssetDetail>(`/api/workspaces/${workspace.id}/assets`, {
        ...form,
        criticality: Number(form.criticality),
      });
    });
    if (ok && created) {
      onSaved();
      navigate(`/assets/${(created as AssetDetail).id}`);
    }
  }

  return (
    <form
      aria-label="New asset"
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
      <div className="sm:col-span-2">
        <TextAreaField label="Description" value={form.description} onChange={set("description")} />
      </div>
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy || !form.name.trim() || !form.owner_user_id}>
          {busy ? "Saving…" : "Create asset"}
        </Button>
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      <div className="sm:col-span-2">
        <FormError error={error} />
      </div>
    </form>
  );
}

import { useId, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { api, type Control, type ControlDetail, type Page, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { EffectivenessBadge } from "../assessments/badges";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import {
  ArchivedBadge,
  canEdit,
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

export function ControlsPage() {
  return <WithWorkspace>{(w) => <ControlList key={w.id} workspace={w} />}</WithWorkspace>;
}

function ControlList({ workspace }: { workspace: Workspace }) {
  const searchId = useId();
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const query = new URLSearchParams();
  for (const key of [
    "q",
    "status",
    "type",
    "include_archived",
    "sort",
    "direction",
    "effectiveness",
  ]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const offset = Number(params.get("offset") ?? 0);
  query.set("limit", String(LIMIT));
  query.set("offset", String(offset));
  const [page, reload] = useResource<Page<Control>>(
    `/api/workspaces/${workspace.id}/controls?${query.toString()}`,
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
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Controls</h1>
          <p className="mt-1 text-sm text-muted">
            The control library: internal control statements with owner, type, nature and frequency.
            Effectiveness is derived from each control's latest current assessment; it cannot be
            edited here.
          </p>
        </div>
        {canEdit(workspace) && !creating && (
          <Button onClick={() => setCreating(true)}>New control</Button>
        )}
      </div>
      {creating && (
        <ControlForm workspace={workspace} onCancel={() => setCreating(false)} onSaved={reload} />
      )}
      <div className="mt-4 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor={searchId} className="block text-sm font-medium">
            Search title or reference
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
          label="Status"
          value={params.get("status") ?? ""}
          onChange={(v) => update("status", v)}
          options={Object.entries(LABELS.controlStatus ?? {})}
        />
        <SelectField
          label="Type"
          value={params.get("type") ?? ""}
          onChange={(v) => update("type", v)}
          options={Object.entries(LABELS.controlType ?? {})}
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
      {page.kind === "loading" && <LoadingRows label="Loading controls" />}
      {page.kind === "error" && <ErrorState error={page.error} />}
      {page.kind === "ok" && page.data.total === 0 && (
        <EmptyState title={params.size ? "No controls match these filters" : "No controls yet"}>
          {params.size ? "Clear the filters to see every control." : "Add the first control."}
        </EmptyState>
      )}
      {page.kind === "ok" && page.data.total > 0 && (
        <>
          <div className="mt-4 overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">{page.data.total} controls</caption>
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Control
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Type · nature · frequency
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Status
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Effectiveness
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Owner
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.data.items.map((c) => (
                  <tr key={c.id} className="border-b border-border last:border-0">
                    <td className="px-3 py-2">
                      <RefLink to={`/controls/${c.id}`} refId={c.ref} text={c.title} />
                      {c.archived_at && <ArchivedBadge />}
                    </td>
                    <td className="px-3 py-2">
                      {label("controlType", c.type)} · {label("nature", c.nature)} ·{" "}
                      {label("frequency", c.frequency)}
                    </td>
                    <td className="px-3 py-2">{label("controlStatus", c.status)}</td>
                    <td className="px-3 py-2">
                      <EffectivenessBadge effectiveness={c.effectiveness} />
                    </td>
                    <td className="px-3 py-2">
                      <OwnerName owner={c.owner} />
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

function ControlForm({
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
    title: "",
    statement: "",
    objective: "",
    type: "preventive",
    nature: "manual",
    frequency: "monthly",
    owner_user_id: "",
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));
  const complete = Object.values(form).every((v) => v.trim() !== "");

  async function submit(e: FormEvent) {
    e.preventDefault();
    let created: ControlDetail | null = null;
    const ok = await run(async () => {
      created = await api.post<ControlDetail>(`/api/workspaces/${workspace.id}/controls`, form);
    });
    if (ok && created) {
      onSaved();
      navigate(`/controls/${(created as ControlDetail).id}`);
    }
  }

  return (
    <form
      aria-label="New control"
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
      <TextAreaField
        label="Control statement"
        required
        value={form.statement}
        onChange={set("statement")}
      />
      <TextAreaField
        label="Objective"
        required
        value={form.objective}
        onChange={set("objective")}
      />
      <SelectField
        label="Type"
        required
        value={form.type}
        onChange={set("type")}
        options={Object.entries(LABELS.controlType ?? {})}
      />
      <SelectField
        label="Nature"
        required
        value={form.nature}
        onChange={set("nature")}
        options={Object.entries(LABELS.nature ?? {})}
      />
      <SelectField
        label="Frequency"
        required
        value={form.frequency}
        onChange={set("frequency")}
        options={Object.entries(LABELS.frequency ?? {})}
      />
      <OwnerSelect
        workspace={workspace}
        value={form.owner_user_id}
        onChange={set("owner_user_id")}
      />
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy || !complete}>
          {busy ? "Saving…" : "Create control"}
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

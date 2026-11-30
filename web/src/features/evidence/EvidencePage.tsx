import { useId, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import {
  api,
  type Evidence,
  type EvidenceDetail,
  type Page,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";
import {
  canEdit,
  DateField,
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
} from "../register/shared";
import { FRESHNESS, FreshnessBadge, IntegrityBadge, SOURCE_KINDS } from "./badges";

const LIMIT = 25;

export function EvidencePage() {
  return <WithWorkspace>{(w) => <EvidenceList key={w.id} workspace={w} />}</WithWorkspace>;
}

function EvidenceList({ workspace }: { workspace: Workspace }) {
  const searchId = useId();
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const query = new URLSearchParams();
  for (const key of ["q", "freshness", "confidentiality", "source_kind", "sort", "direction"]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const offset = Number(params.get("offset") ?? 0);
  query.set("limit", String(LIMIT));
  query.set("offset", String(offset));
  const [page, reload] = useResource<Page<Evidence>>(
    `/api/workspaces/${workspace.id}/evidence?${query.toString()}`,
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
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Evidence</h1>
          <p className="mt-1 text-sm text-muted">
            Files and attestations with their source, owner and review date. Every file is an
            immutable version with a SHA-256 checksum; freshness comes from the review date.
          </p>
        </div>
        {canEdit(workspace) && !creating && (
          <Button onClick={() => setCreating(true)}>New evidence</Button>
        )}
      </div>
      {creating && (
        <EvidenceForm workspace={workspace} onCancel={() => setCreating(false)} onSaved={reload} />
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
          label="Freshness"
          value={params.get("freshness") ?? ""}
          onChange={(v) => update("freshness", v)}
          options={Object.entries(FRESHNESS)}
        />
        <SelectField
          label="Confidentiality"
          value={params.get("confidentiality") ?? ""}
          onChange={(v) => update("confidentiality", v)}
          options={Object.entries(LABELS.classification ?? {})}
        />
        <SelectField
          label="Source kind"
          value={params.get("source_kind") ?? ""}
          onChange={(v) => update("source_kind", v)}
          options={Object.entries(SOURCE_KINDS)}
        />
      </div>
      {page.kind === "loading" && <LoadingRows label="Loading evidence" />}
      {page.kind === "error" && <ErrorState error={page.error} />}
      {page.kind === "ok" && page.data.total === 0 && (
        <EmptyState title={params.size ? "No evidence matches these filters" : "No evidence yet"}>
          {params.size ? "Clear the filters to see all evidence." : "Add the first item."}
        </EmptyState>
      )}
      {page.kind === "ok" && page.data.total > 0 && (
        <>
          <div className="mt-4 overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">{page.data.total} evidence items</caption>
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Evidence
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Freshness
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Review by
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Confidentiality
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Current version
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Owner
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.data.items.map((e) => (
                  <tr key={e.id} className="border-b border-border last:border-0">
                    <td className="px-3 py-2">
                      <RefLink to={`/evidence/${e.id}`} refId={e.ref} text={e.title} />
                      <div className="text-xs text-muted">{SOURCE_KINDS[e.source_kind]}</div>
                    </td>
                    <td className="px-3 py-2">
                      <FreshnessBadge state={e.freshness} days={e.days_to_review} />
                    </td>
                    <td className="px-3 py-2">{e.review_by}</td>
                    <td className="px-3 py-2">{label("classification", e.confidentiality)}</td>
                    <td className="px-3 py-2">
                      {e.current_version_no === null ? (
                        <span className="text-muted">No version yet</span>
                      ) : (
                        <span className="flex flex-wrap items-center gap-2">
                          v{e.current_version_no} <IntegrityBadge state={e.integrity} />
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      <OwnerName owner={e.owner} />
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

function EvidenceForm({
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
    description: "",
    source: "",
    source_kind: "",
    owner_user_id: "",
    collected_at: "",
    review_by: "",
    confidentiality: "",
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));
  const complete = Object.entries(form).every(([k, v]) => k === "description" || v.trim() !== "");

  async function submit(e: FormEvent) {
    e.preventDefault();
    let created: EvidenceDetail | null = null;
    const ok = await run(async () => {
      created = await api.post<EvidenceDetail>(`/api/workspaces/${workspace.id}/evidence`, form);
    });
    if (ok && created) {
      onSaved();
      navigate(`/evidence/${(created as EvidenceDetail).id}`);
    }
  }

  return (
    <form
      aria-label="New evidence"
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
      <TextField
        label="Source"
        required
        maxLength={200}
        value={form.source}
        onChange={set("source")}
        hint="Where it came from, e.g. “IdP admin console export”."
      />
      <SelectField
        label="Source kind"
        required
        value={form.source_kind}
        onChange={set("source_kind")}
        options={Object.entries(SOURCE_KINDS)}
      />
      <OwnerSelect
        workspace={workspace}
        value={form.owner_user_id}
        onChange={set("owner_user_id")}
      />
      <SelectField
        label="Confidentiality"
        required
        value={form.confidentiality}
        onChange={set("confidentiality")}
        options={Object.entries(LABELS.classification ?? {})}
      />
      <DateField label="Collected on" value={form.collected_at} onChange={set("collected_at")} />
      <DateField label="Review by" value={form.review_by} onChange={set("review_by")} />
      <div className="sm:col-span-2">
        <TextAreaField label="Description" value={form.description} onChange={set("description")} />
      </div>
      <p className="text-xs text-muted sm:col-span-2">
        Restricted files can be downloaded only by assessors and owners; viewers and contributors
        see the metadata. Upload the file after creating the record.
      </p>
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy || !complete}>
          {busy ? "Saving…" : "Create evidence"}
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

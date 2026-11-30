import { useId, useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { api, type Page, type Risk, type RiskDetail, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { AcceptanceBadge } from "../remediation/badges";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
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
  Pagination,
  RefLink,
  SelectField,
  TextAreaField,
  useAction,
  WithWorkspace,
} from "./shared";

const LIMIT = 25;

export function RisksPage() {
  return <WithWorkspace>{(w) => <RiskList key={w.id} workspace={w} />}</WithWorkspace>;
}

function RiskList({ workspace }: { workspace: Workspace }) {
  const searchId = useId();
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const query = new URLSearchParams();
  for (const key of [
    "q",
    "status",
    "treatment",
    "include_archived",
    "sort",
    "direction",
    "reduction",
    "acceptance",
  ]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const offset = Number(params.get("offset") ?? 0);
  query.set("limit", String(LIMIT));
  query.set("offset", String(offset));
  const [page, reload] = useResource<Page<Risk>>(
    `/api/workspaces/${workspace.id}/risks?${query.toString()}`,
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
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Risks</h1>
          <p className="mt-1 text-sm text-muted">
            The risk register: scenario, threat, vulnerability, impact, owner, treatment, review
            date, and inherent and residual ratings on the workspace's risk matrix.
          </p>
        </div>
        {canEdit(workspace) && !creating && (
          <Button onClick={() => setCreating(true)}>New risk</Button>
        )}
      </div>
      {creating && (
        <RiskForm workspace={workspace} onCancel={() => setCreating(false)} onSaved={reload} />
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
          options={Object.entries(LABELS.riskStatus ?? {})}
        />
        <SelectField
          label="Treatment"
          value={params.get("treatment") ?? ""}
          onChange={(v) => update("treatment", v)}
          options={Object.entries(LABELS.treatment ?? {})}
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
            ["title:asc", "Title"],
            ["review_date:asc", "Review date (soonest first)"],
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
      {page.kind === "loading" && <LoadingRows label="Loading risks" />}
      {page.kind === "error" && <ErrorState error={page.error} />}
      {page.kind === "ok" && page.data.total === 0 && (
        <EmptyState title={params.size ? "No risks match these filters" : "No risks yet"}>
          {params.size ? "Clear the filters to see every risk." : "Record the first risk."}
        </EmptyState>
      )}
      {page.kind === "ok" && page.data.total > 0 && (
        <>
          <div className="mt-4 overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">{page.data.total} risks</caption>
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Risk
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Inherent
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Residual
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Status
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Treatment
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Review by
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Owner
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.data.items.map((r) => (
                  <tr key={r.id} className="border-b border-border last:border-0">
                    <td className="px-3 py-2">
                      <RefLink to={`/risks/${r.id}`} refId={r.ref} text={r.title} />
                      {r.archived_at && <ArchivedBadge />}
                    </td>
                    <td className="px-3 py-2">
                      {r.inherent_band ?? <span className="text-muted">Not rated</span>}
                    </td>
                    <td className="px-3 py-2">
                      {r.residual_band ?? <span className="text-muted">Not rated</span>}
                    </td>
                    <td className="px-3 py-2">
                      {label("riskStatus", r.status)}
                      {r.acceptance.state !== "none" && (
                        <div className="mt-1">
                          <AcceptanceBadge state={r.acceptance.state} />
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2">{label("treatment", r.treatment)}</td>
                    <td className="px-3 py-2">{r.review_date}</td>
                    <td className="px-3 py-2">
                      <OwnerName owner={r.owner} />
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

function RiskForm({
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
    scenario: "",
    threat: "",
    vulnerability: "",
    impact_description: "",
    owner_user_id: "",
    treatment: "mitigate",
    status: "draft",
    review_date: "",
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));
  const complete = Object.values(form).every((v) => v.trim() !== "");

  async function submit(e: FormEvent) {
    e.preventDefault();
    let created: RiskDetail | null = null;
    const ok = await run(async () => {
      created = await api.post<RiskDetail>(`/api/workspaces/${workspace.id}/risks`, form);
    });
    if (ok && created) {
      onSaved();
      navigate(`/risks/${(created as RiskDetail).id}`);
    }
  }

  return (
    <form
      aria-label="New risk"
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
      <TextAreaField label="Scenario" required value={form.scenario} onChange={set("scenario")} />
      <TextAreaField label="Threat" required value={form.threat} onChange={set("threat")} />
      <TextAreaField
        label="Vulnerability"
        required
        value={form.vulnerability}
        onChange={set("vulnerability")}
      />
      <TextAreaField
        label="Impact"
        required
        value={form.impact_description}
        onChange={set("impact_description")}
      />
      <OwnerSelect
        workspace={workspace}
        value={form.owner_user_id}
        onChange={set("owner_user_id")}
      />
      <SelectField
        label="Treatment"
        required
        value={form.treatment}
        onChange={set("treatment")}
        options={Object.entries(LABELS.treatment ?? {})}
      />
      <SelectField
        label="Status"
        required
        value={form.status}
        onChange={set("status")}
        options={[
          ["draft", "Draft"],
          ["open", "Open"],
        ]}
      />
      <DateField label="Review by" value={form.review_date} onChange={set("review_date")} />
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy || !complete}>
          {busy ? "Saving…" : "Create risk"}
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

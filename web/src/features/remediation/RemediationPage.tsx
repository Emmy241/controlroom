import { useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import {
  api,
  type Control,
  type Page,
  type Remediation,
  type RemediationDetail,
  type Risk,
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
  OwnerName,
  OwnerSelect,
  Pagination,
  RefLink,
  SelectField,
  TextAreaField,
  useAction,
  WithWorkspace,
} from "../register/shared";
import { REMEDIATION_STATUSES, RemediationState } from "./badges";

const LIMIT = 25;

export function RemediationPage() {
  return <WithWorkspace>{(w) => <RemediationList key={w.id} workspace={w} />}</WithWorkspace>;
}

function RemediationList({ workspace }: { workspace: Workspace }) {
  const [params, setParams] = useSearchParams();
  const preRisk = params.get("risk") ?? "";
  const preControl = params.get("control") ?? "";
  const [creating, setCreating] = useState(Boolean(preRisk || preControl));
  const query = new URLSearchParams();
  for (const key of ["status", "overdue", "q"]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const offset = Number(params.get("offset") ?? 0);
  query.set("limit", String(LIMIT));
  query.set("offset", String(offset));
  const [page] = useResource<Page<Remediation>>(
    `/api/workspaces/${workspace.id}/remediation?${query.toString()}`,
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
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Remediation</h1>
          <p className="mt-1 text-sm text-muted">
            Actions with an owner and a due date, linked to a risk or a control. An action is closed
            only when an assessor or owner other than its owner validates it with evidence. Overdue
            is computed in the workspace's timezone.
          </p>
        </div>
        {canEdit(workspace) && !creating && (
          <Button onClick={() => setCreating(true)}>New action</Button>
        )}
      </div>
      {creating && (
        <ActionForm
          workspace={workspace}
          riskId={preRisk}
          controlId={preControl}
          onCancel={() => setCreating(false)}
        />
      )}
      <div className="mt-4 grid max-w-xl gap-3 sm:grid-cols-2">
        <SelectField
          label="Status"
          value={params.get("status") ?? ""}
          onChange={(v) => update("status", v)}
          options={Object.entries(REMEDIATION_STATUSES)}
        />
        <SelectField
          label="Due"
          value={params.get("overdue") ?? ""}
          onChange={(v) => update("overdue", v)}
          options={[
            ["true", "Overdue"],
            ["false", "Not overdue"],
          ]}
        />
      </div>
      {page.kind === "loading" && <LoadingRows label="Loading remediation actions" />}
      {page.kind === "error" && <ErrorState error={page.error} />}
      {page.kind === "ok" && page.data.total === 0 && (
        <EmptyState title={params.size ? "No actions match" : "No remediation actions yet"}>
          {canEdit(workspace) ? "Add one from a risk, a control or here." : ""}
        </EmptyState>
      )}
      {page.kind === "ok" && page.data.total > 0 && (
        <>
          <div className="mt-4 overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">{page.data.total} remediation actions</caption>
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Action
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Linked to
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Due
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    State
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Owner
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.data.items.map((a) => (
                  <tr key={a.id} className="border-b border-border align-top last:border-0">
                    <td className="px-3 py-2">
                      <RefLink to={`/remediation/${a.id}`} refId={a.ref} text={a.title} />
                    </td>
                    <td className="px-3 py-2 text-xs">
                      {a.risk && <div className="font-mono">{a.risk.ref}</div>}
                      {a.control && <div className="font-mono">{a.control.ref}</div>}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">{a.due_date}</td>
                    <td className="px-3 py-2">
                      <RemediationState item={a} />
                    </td>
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

function ActionForm({
  workspace,
  riskId,
  controlId,
  onCancel,
}: {
  workspace: Workspace;
  riskId: string;
  controlId: string;
  onCancel: () => void;
}) {
  const navigate = useNavigate();
  const [risks] = useResource<Page<Risk>>(`/api/workspaces/${workspace.id}/risks?limit=200`);
  const [controls] = useResource<Page<Control>>(
    `/api/workspaces/${workspace.id}/controls?limit=200`,
  );
  const [form, setForm] = useState({
    title: "",
    description: "",
    risk_id: riskId,
    control_id: controlId,
    owner_user_id: "",
    due_date: "",
  });
  const { busy, error, run } = useAction();
  const set = (key: keyof typeof form) => (value: string) => setForm({ ...form, [key]: value });

  function submit(e: FormEvent) {
    e.preventDefault();
    let created: RemediationDetail | null = null;
    void run(async () => {
      created = await api.post<RemediationDetail>(`/api/workspaces/${workspace.id}/remediation`, {
        ...form,
        risk_id: form.risk_id || null,
        control_id: form.control_id || null,
      });
    }).then((ok) => {
      if (ok && created) navigate(`/remediation/${(created as RemediationDetail).id}`);
    });
  }

  if (risks.kind !== "ok" || controls.kind !== "ok") {
    return <LoadingRows label="Loading the form" rows={2} />;
  }
  return (
    <form
      aria-label="New remediation action"
      onSubmit={submit}
      className="mt-4 grid gap-3 rounded-md border border-border bg-surface p-4 sm:grid-cols-2"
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
      <div className="sm:col-span-2">
        <TextAreaField label="Description" value={form.description} onChange={set("description")} />
      </div>
      <SelectField
        label="Risk"
        value={form.risk_id}
        onChange={set("risk_id")}
        options={risks.data.items
          .filter((r) => !r.archived_at)
          .map((r) => [r.id, `${r.ref} · ${r.title}`])}
      />
      <SelectField
        label="Control"
        value={form.control_id}
        onChange={set("control_id")}
        options={controls.data.items
          .filter((c) => !c.archived_at)
          .map((c) => [c.id, `${c.ref} · ${c.title}`])}
      />
      <OwnerSelect
        workspace={workspace}
        value={form.owner_user_id}
        onChange={set("owner_user_id")}
      />
      <DateField label="Due date" value={form.due_date} onChange={set("due_date")} />
      <p className="text-xs text-muted sm:col-span-2">
        Link the action to a risk, a control or both.
      </p>
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy || !(form.risk_id || form.control_id)}>
          Create action
        </Button>
        <Button variant="secondary" type="button" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      <div className="sm:col-span-2">
        <FormError error={error} />
      </div>
    </form>
  );
}

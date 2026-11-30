import { useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router";
import {
  api,
  type Assessment,
  type AssessmentDetail,
  type Control,
  type Member,
  type Page,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { can } from "../workspaces/WorkspaceProvider";
import {
  DateField,
  FormError,
  OwnerName,
  Pagination,
  RefLink,
  SelectField,
  useAction,
  WithWorkspace,
} from "../register/shared";
import { AssessmentState, ConclusionBadge, STATUSES } from "./badges";

const LIMIT = 25;

export function canAssess(workspace: Workspace): boolean {
  return can(workspace, "assurance.perform");
}

export function AssessmentsPage() {
  return <WithWorkspace>{(w) => <AssessmentList key={w.id} workspace={w} />}</WithWorkspace>;
}

function AssessmentList({ workspace }: { workspace: Workspace }) {
  const [params, setParams] = useSearchParams();
  const preselected = params.get("control") ?? "";
  const [creating, setCreating] = useState(Boolean(preselected));
  const query = new URLSearchParams();
  for (const key of ["status", "control_id"]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const offset = Number(params.get("offset") ?? 0);
  query.set("limit", String(LIMIT));
  query.set("offset", String(offset));
  const [page] = useResource<Page<Assessment>>(
    `/api/workspaces/${workspace.id}/assessments?${query.toString()}`,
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
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Assessments</h1>
          <p className="mt-1 text-sm text-muted">
            One control, one period. Design and operating effectiveness are concluded separately,
            from recorded tests bound to evidence. A control's effectiveness is derived from its
            latest current assessment and is never typed in.
          </p>
        </div>
        {canAssess(workspace) && !creating && (
          <Button onClick={() => setCreating(true)}>New assessment</Button>
        )}
      </div>
      {creating && (
        <AssessmentForm
          workspace={workspace}
          controlId={preselected}
          onCancel={() => setCreating(false)}
        />
      )}
      <div className="mt-4 max-w-xs">
        <SelectField
          label="Status"
          value={params.get("status") ?? ""}
          onChange={(v) => update("status", v)}
          options={Object.entries(STATUSES)}
        />
      </div>
      {page.kind === "loading" && <LoadingRows label="Loading assessments" />}
      {page.kind === "error" && <ErrorState error={page.error} />}
      {page.kind === "ok" && page.data.total === 0 && (
        <EmptyState title={params.size ? "No assessments match" : "No assessments yet"}>
          {canAssess(workspace)
            ? "Start one for a control and a period."
            : "Assessors and owners start assessments."}
        </EmptyState>
      )}
      {page.kind === "ok" && page.data.total > 0 && (
        <>
          <div className="mt-4 overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">{page.data.total} assessments</caption>
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Assessment
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Period
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    State
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Conclusions
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Assessor
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.data.items.map((a) => (
                  <tr key={a.id} className="border-b border-border last:border-0 align-top">
                    <td className="px-3 py-2">
                      <RefLink to={`/assessments/${a.id}`} refId={a.ref} text={a.control.title} />
                      <div className="font-mono text-xs text-muted">{a.control.ref}</div>
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap">
                      {a.period_start} – {a.period_end}
                    </td>
                    <td className="px-3 py-2">
                      <AssessmentState a={a} />
                    </td>
                    <td className="px-3 py-2">
                      {a.status === "concluded" ? (
                        <span className="flex flex-col gap-1">
                          <ConclusionBadge kind="Design" value={a.design_conclusion} />
                          <ConclusionBadge
                            kind="Operating"
                            value={a.operating_conclusion}
                            withExceptions={a.with_exceptions}
                          />
                        </span>
                      ) : (
                        <span className="text-muted">
                          {a.test_count} test{a.test_count === 1 ? "" : "s"} recorded
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      <OwnerName owner={a.assessor} />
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

function AssessmentForm({
  workspace,
  controlId,
  onCancel,
}: {
  workspace: Workspace;
  controlId: string;
  onCancel: () => void;
}) {
  const navigate = useNavigate();
  const [controls] = useResource<Page<Control>>(
    `/api/workspaces/${workspace.id}/controls?limit=200`,
  );
  const [members] = useResource<Member[]>(`/api/workspaces/${workspace.id}/members`);
  const [form, setForm] = useState({
    control_id: controlId,
    period_start: "",
    period_end: "",
    assessor_user_id: "",
  });
  const { busy, error, run } = useAction();
  const set = (key: keyof typeof form) => (value: string) => setForm({ ...form, [key]: value });

  function submit(e: FormEvent) {
    e.preventDefault();
    let created: AssessmentDetail | null = null;
    void run(async () => {
      created = await api.post<AssessmentDetail>(
        `/api/workspaces/${workspace.id}/assessments`,
        form,
      );
    }).then((ok) => {
      if (ok && created) navigate(`/assessments/${(created as AssessmentDetail).id}`);
    });
  }

  if (controls.kind !== "ok" || members.kind !== "ok") {
    return <LoadingRows label="Loading the form" rows={2} />;
  }
  const assessors = members.data.filter((m) => m.role === "assessor" || m.role === "owner");
  return (
    <form
      aria-label="New assessment"
      onSubmit={submit}
      className="mt-4 grid gap-3 rounded-md border border-border bg-surface p-4 sm:grid-cols-2"
    >
      <div className="sm:col-span-2">
        <SelectField
          label="Control"
          required
          value={form.control_id}
          onChange={set("control_id")}
          options={controls.data.items
            .filter((c) => !c.archived_at)
            .map((c) => [c.id, `${c.ref} · ${c.title}`])}
        />
      </div>
      <DateField label="Period start" value={form.period_start} onChange={set("period_start")} />
      <DateField label="Period end" value={form.period_end} onChange={set("period_end")} />
      <SelectField
        label="Assessor"
        required
        value={form.assessor_user_id}
        onChange={set("assessor_user_id")}
        options={assessors.map((m) => [m.user_id, m.display_name])}
      />
      <p className="text-xs text-muted sm:col-span-2">
        The control owner cannot conclude their own control's assessment (separation of duties).
      </p>
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy}>
          Create assessment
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

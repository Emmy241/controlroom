import { useId, useState } from "react";
import { Link, useParams } from "react-router";
import { api, type ControlDetail, type FrameworkRef, type Workspace } from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { canAssess } from "../assessments/AssessmentsPage";
import { RemediationList } from "../remediation/RiskGovernance";
import {
  AssessmentState,
  CONCLUSIONS,
  ConclusionBadge,
  EffectivenessBadge,
} from "../assessments/badges";
import {
  ArchivedBadge,
  canEdit,
  FormError,
  label,
  MappingDisclaimer,
  OwnerName,
  RefLink,
  Section,
  SelectField,
  TextAreaField,
  useAction,
  WithWorkspace,
} from "./shared";

export function ControlDetailPage() {
  const { controlId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <ControlDetailView key={controlId} workspace={w} id={controlId} />}
    </WithWorkspace>
  );
}

function ControlDetailView({ workspace, id }: { workspace: Workspace; id: string }) {
  const url = `/api/workspaces/${workspace.id}/controls/${id}` as const;
  const [control, reload] = useResource<ControlDetail>(url);
  const action = useAction();
  if (control.kind === "loading") return <LoadingRows label="Loading control" />;
  if (control.kind === "error") return <ErrorState error={control.error} />;
  const c = control.data;
  const editable = canEdit(workspace);

  return (
    <article aria-labelledby="control-title">
      <Link to="/controls" className="text-sm underline">
        ← All controls
      </Link>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
        <h1 id="control-title" className="text-2xl font-semibold tracking-tight">
          <span className="font-mono text-base text-muted">{c.ref}</span> {c.title}
          {c.archived_at && <ArchivedBadge />}
        </h1>
        {editable && (
          <div className="flex gap-2">
            {!c.archived_at && (
              <Button
                variant="secondary"
                disabled={action.busy}
                onClick={() =>
                  void action
                    .run(() =>
                      api.patch(url, { status: c.status === "active" ? "retired" : "active" }),
                    )
                    .then((ok) => ok && reload())
                }
              >
                {c.status === "active" ? "Retire" : "Reactivate"}
              </Button>
            )}
            <Button
              variant="secondary"
              disabled={action.busy}
              onClick={() =>
                void action
                  .run(() => api.post(`${url}/${c.archived_at ? "unarchive" : "archive"}`))
                  .then((ok) => ok && reload())
              }
            >
              {c.archived_at ? "Unarchive" : "Archive"}
            </Button>
          </div>
        )}
      </div>
      <FormError error={action.error} />
      <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted">Statement</dt>
        <dd className="whitespace-pre-wrap">{c.statement}</dd>
        <dt className="text-muted">Objective</dt>
        <dd className="whitespace-pre-wrap">{c.objective}</dd>
        <dt className="text-muted">Type · nature</dt>
        <dd>
          {label("controlType", c.type)} · {label("nature", c.nature)}
        </dd>
        <dt className="text-muted">Frequency</dt>
        <dd>{label("frequency", c.frequency)}</dd>
        <dt className="text-muted">Status</dt>
        <dd>{label("controlStatus", c.status)}</dd>
        <dt className="text-muted">Owner</dt>
        <dd>
          <OwnerName owner={c.owner} />
        </dd>
        <dt className="text-muted">Effectiveness</dt>
        <dd>
          <EffectivenessBadge effectiveness={c.effectiveness} />
          {c.effectiveness.assessment_ref && (
            <span className="ml-2 text-xs text-muted">
              from {c.effectiveness.assessment_ref}
              {c.effectiveness.valid_until && `, valid until ${c.effectiveness.valid_until}`}
            </span>
          )}
          <span className="mt-1 block text-xs text-muted">
            Design: {CONCLUSIONS[c.effectiveness.design]} · Operating:{" "}
            {CONCLUSIONS[c.effectiveness.operating]}
          </span>
        </dd>
      </dl>
      <p className="mt-3 rounded-sm border border-info/30 bg-info/5 px-3 py-2 text-xs text-info">
        <span aria-hidden="true">ⓘ </span>
        {c.effectiveness_note}
      </p>
      <Mappings
        workspace={workspace}
        control={c}
        editable={editable && !c.archived_at}
        onChange={reload}
      />
      <Section id="control-assessments" title={`Assessments (${String(c.assessments.length)})`}>
        {c.assessments.length === 0 ? (
          <p className="text-sm text-muted">This control has never been assessed.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {c.assessments.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-2">
                <RefLink
                  to={`/assessments/${a.id}`}
                  refId={a.ref}
                  text={`${a.period_start} – ${a.period_end}`}
                />
                <AssessmentState a={a} />
                {a.status === "concluded" && (
                  <>
                    <ConclusionBadge kind="Design" value={a.design_conclusion} />
                    <ConclusionBadge
                      kind="Operating"
                      value={a.operating_conclusion}
                      withExceptions={a.with_exceptions}
                    />
                  </>
                )}
              </li>
            ))}
          </ul>
        )}
        {canAssess(workspace) && !c.archived_at && (
          <Link to={`/assessments?control=${c.id}`} className="mt-3 inline-block text-sm underline">
            New assessment of this control
          </Link>
        )}
      </Section>
      <RemediationList
        items={c.remediation}
        newLink={`/remediation?control=${c.id}`}
        editable={editable && !c.archived_at}
      />
      <Section id="control-risks" title={`Risks (${c.risks.length})`}>
        {c.risks.length === 0 ? (
          <p className="text-sm text-muted">No risk is linked to this control yet.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {c.risks.map((r) => (
              <li key={r.id}>
                <RefLink to={`/risks/${r.id}`} refId={r.ref} text={r.title} />
              </li>
            ))}
          </ul>
        )}
      </Section>
    </article>
  );
}

function Mappings({
  workspace,
  control,
  editable,
  onChange,
}: {
  workspace: Workspace;
  control: ControlDetail;
  editable: boolean;
  onChange: () => void;
}) {
  const searchId = useId();
  const [framework, setFramework] = useState("NIST-CSF");
  const [q, setQ] = useState("");
  const [refId, setRefId] = useState("");
  const [rationale, setRationale] = useState("");
  const { busy, error, run } = useAction();
  const query = new URLSearchParams({ framework, limit: "300" });
  if (q) query.set("q", q);
  const [refs] = useResource<FrameworkRef[]>(
    `/api/workspaces/${workspace.id}/framework-refs?${query.toString()}`,
  );
  const base = `/api/workspaces/${workspace.id}/controls/${control.id}/mappings` as const;

  return (
    <Section id="control-mappings" title="Framework references">
      <MappingDisclaimer text={control.mapping_disclaimer} />
      {control.mappings.length === 0 ? (
        <p className="mt-2 text-sm text-muted">No framework reference mapped yet.</p>
      ) : (
        <ul className="mt-2 space-y-2 text-sm">
          {control.mappings.map((m) => (
            <li key={m.id} className="rounded-sm border border-border p-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs">
                  {m.framework_ref.framework === "ISO27001" ? "ISO/IEC 27001:2022" : "NIST CSF 2.0"}{" "}
                  {m.framework_ref.ref_id}
                </span>
                <span>{m.framework_ref.label}</span>
                {editable && (
                  <button
                    type="button"
                    className="text-xs underline"
                    aria-label={`Remove mapping ${m.framework_ref.ref_id}`}
                    onClick={() =>
                      void run(() => api.delete(`${base}/${m.id}`)).then((ok) => ok && onChange())
                    }
                  >
                    Remove
                  </button>
                )}
              </div>
              <div className="text-xs text-muted">Rationale: {m.rationale}</div>
            </li>
          ))}
        </ul>
      )}
      {editable && (
        <form
          aria-label="Add framework reference"
          className="mt-3 grid gap-2 sm:grid-cols-2"
          onSubmit={(e) => {
            e.preventDefault();
            void run(() => api.post(base, { framework_ref_id: Number(refId), rationale })).then(
              (ok) => {
                if (ok) {
                  setRefId("");
                  setRationale("");
                  onChange();
                }
              },
            );
          }}
        >
          <SelectField
            label="Framework"
            required
            value={framework}
            onChange={(v) => {
              setFramework(v);
              setRefId("");
            }}
            options={[
              ["NIST-CSF", "NIST CSF 2.0"],
              ["ISO27001", "ISO/IEC 27001:2022 Annex A"],
            ]}
          />
          <div>
            <label htmlFor={searchId} className="block text-sm font-medium">
              Filter references
            </label>
            <input
              id={searchId}
              type="search"
              maxLength={100}
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="mt-1 block w-full rounded-sm border border-border bg-surface px-3 py-2 text-sm"
            />
          </div>
          <div className="sm:col-span-2">
            <SelectField
              label="Reference"
              required
              value={refId}
              onChange={setRefId}
              options={
                refs.kind === "ok"
                  ? refs.data.map((r) => [String(r.id), `${r.ref_id} · ${r.label}`])
                  : []
              }
            />
          </div>
          <div className="sm:col-span-2">
            <TextAreaField
              label="Rationale (why this control relates to the reference)"
              required
              maxLength={1000}
              value={rationale}
              onChange={setRationale}
            />
          </div>
          <div>
            <Button type="submit" disabled={busy || !refId || rationale.trim().length < 10}>
              Add reference
            </Button>
          </div>
        </form>
      )}
      <div className="mt-2">
        <FormError error={error} />
      </div>
    </Section>
  );
}

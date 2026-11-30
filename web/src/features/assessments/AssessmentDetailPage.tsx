import { useId, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  type AssessmentDetail,
  type Conclusion,
  type Evidence,
  type EvidenceDetail,
  type Page,
  type TestKind,
  type TestRecord,
  type TestResult,
  type Violation,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { StatusBadge } from "../../components/StatusBadge";
import { TextField } from "../../components/TextField";
import { FRESHNESS, IntegrityBadge } from "../evidence/badges";
import {
  DateField,
  errorText,
  FormError,
  OwnerName,
  Section,
  SelectField,
  TextAreaField,
  useAction,
  WithWorkspace,
} from "../register/shared";
import { canAssess } from "./AssessmentsPage";
import { AssessmentState, CONCLUSIONS, ConclusionBadge, RESULTS } from "./badges";

export function AssessmentDetailPage() {
  const { assessmentId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <AssessmentDetailView key={assessmentId} workspace={w} id={assessmentId} />}
    </WithWorkspace>
  );
}

function AssessmentDetailView({ workspace, id }: { workspace: Workspace; id: string }) {
  const url = `/api/workspaces/${workspace.id}/assessments/${id}` as const;
  const [assessment, reload] = useResource<AssessmentDetail>(url);
  if (assessment.kind === "loading") return <LoadingRows label="Loading assessment" />;
  if (assessment.kind === "error") return <ErrorState error={assessment.error} />;
  const a = assessment.data;
  const open = a.status !== "concluded";
  const assess = canAssess(workspace);

  return (
    <article aria-labelledby="assessment-title">
      <Link to="/assessments" className="text-sm underline">
        ← All assessments
      </Link>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <h1 id="assessment-title" className="text-2xl font-semibold tracking-tight">
          <span className="font-mono text-base text-muted">{a.ref}</span> {a.control.title}
        </h1>
        <AssessmentState a={a} />
      </div>
      <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted">Control</dt>
        <dd>
          <Link to={`/controls/${a.control.id}`} className="underline">
            <span className="font-mono text-xs">{a.control.ref}</span> {a.control.title}
          </Link>
        </dd>
        <dt className="text-muted">Control owner</dt>
        <dd>
          <OwnerName owner={a.control_owner} />
        </dd>
        <dt className="text-muted">Period</dt>
        <dd>
          {a.period_start} – {a.period_end}
        </dd>
        <dt className="text-muted">Assessor</dt>
        <dd>
          <OwnerName owner={a.assessor} />
        </dd>
        {a.concluded_at && (
          <>
            <dt className="text-muted">Concluded</dt>
            <dd>{formatTimestamp(a.concluded_at)}</dd>
            <dt className="text-muted">Valid until</dt>
            <dd>
              {a.valid_until}
              {a.expired && <span className="text-danger"> (expired)</span>}
            </dd>
          </>
        )}
      </dl>
      <p className="mt-3 rounded-sm border border-info/30 bg-info/5 px-3 py-2 text-xs text-info">
        <span aria-hidden="true">ⓘ </span>
        {a.effectiveness_note}
      </p>
      {a.integrity === "integrity_failed" && (
        <div className="mt-3">
          <Alert tone="danger">
            Evidence integrity check failed: a file this assessment relied on no longer matches its
            recorded checksum. The control is shown as not tested until it is re-assessed.
          </Alert>
        </div>
      )}

      {open ? (
        assess && <Conclude url={url} assessment={a} onDone={reload} />
      ) : (
        <Section id="assessment-conclusion" title="Conclusion">
          <div className="space-y-3 text-sm">
            <div>
              <ConclusionBadge kind="Design" value={a.design_conclusion} />
              {a.design_rationale && (
                <p className="mt-1 whitespace-pre-wrap">{a.design_rationale}</p>
              )}
            </div>
            <div>
              <ConclusionBadge
                kind="Operating"
                value={a.operating_conclusion}
                withExceptions={a.with_exceptions}
              />
              {a.operating_rationale && (
                <p className="mt-1 whitespace-pre-wrap">{a.operating_rationale}</p>
              )}
            </div>
          </div>
        </Section>
      )}

      <Section id="assessment-tests" title={`Test records (${String(a.tests.length)})`}>
        {a.tests.length === 0 ? (
          <p className="text-sm text-muted">No test recorded yet.</p>
        ) : (
          <ol className="space-y-4">
            {a.tests.map((t) => (
              <TestItem key={t.id} test={t} />
            ))}
          </ol>
        )}
        {!open && (
          <p className="mt-3 text-xs text-muted">
            The assessment is concluded, so its test records can no longer change.
          </p>
        )}
        {open && assess && <AddTest url={url} workspace={workspace} onAdded={reload} />}
      </Section>
    </article>
  );
}

function TestItem({ test: t }: { test: TestRecord }) {
  const resultTone = t.result === "fail" ? "danger" : t.result === "pass" ? "success" : "neutral";
  return (
    <li className="rounded-sm border border-border p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs">{t.ref}</span>
        <StatusBadge
          tone="neutral"
          label={t.kind === "design" ? "Design test" : "Operating test"}
        />
        <StatusBadge tone={resultTone} label={RESULTS[t.result]} />
        <span className="text-xs text-muted">
          Performed {t.performed_at} by {t.performed_by.display_name}
        </span>
      </div>
      <dl className="mt-2 grid gap-x-4 gap-y-1 sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted">Procedure</dt>
        <dd className="whitespace-pre-wrap">{t.procedure}</dd>
        <dt className="text-muted">Population</dt>
        <dd>
          {t.population_description}
          {t.population_size !== null && ` (${String(t.population_size)} items)`}
        </dd>
        <dt className="text-muted">Sample</dt>
        <dd>
          {t.sample_size} · {t.sampling_method}
        </dd>
        <dt className="text-muted">Expected</dt>
        <dd className="whitespace-pre-wrap">{t.expected_result}</dd>
        <dt className="text-muted">Observed</dt>
        <dd className="whitespace-pre-wrap">{t.observed_result}</dd>
        <dt className="text-muted">Exceptions</dt>
        <dd>
          {t.exceptions_count === 0 ? "None" : String(t.exceptions_count)}
          {t.exceptions_detail && <span className="block">{t.exceptions_detail}</span>}
          {t.exception_rationale && (
            <span className="block text-muted">Rationale: {t.exception_rationale}</span>
          )}
        </dd>
      </dl>
      <h3 className="mt-2 text-xs font-semibold">Bound evidence</h3>
      {t.evidence.length === 0 ? (
        <p className="text-xs text-muted">None bound.</p>
      ) : (
        <ul className="mt-1 space-y-1">
          {t.evidence.map((b) => (
            <li key={b.version_id} className="flex flex-wrap items-center gap-2 text-xs">
              <Link to={`/evidence/${b.evidence_id}`} className="underline">
                <span className="font-mono">{b.evidence_ref}</span> v{b.version_no}{" "}
                {b.evidence_title}
              </Link>
              <StatusBadge
                tone={
                  b.freshness === "expired"
                    ? "danger"
                    : b.freshness === "current"
                      ? "success"
                      : "neutral"
                }
                label={`Now ${FRESHNESS[b.freshness].toLowerCase()}`}
              />
              {b.expired_at_performance && (
                <StatusBadge tone="danger" label="Expired when performed" />
              )}
              <IntegrityBadge state={b.integrity} />
              {b.sha256_at_binding && (
                <span className="font-mono text-muted" title="SHA-256 when bound">
                  sha256 {b.sha256_at_binding.slice(0, 16)}…
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

const CONCLUSION_OPTIONS = Object.entries(CONCLUSIONS) as [Conclusion, string][];

function violationsOf(error: unknown): Violation[] | null {
  if (!(error instanceof ApiError) || error.status !== 422) return null;
  const detail = (error.data as { detail?: unknown } | null)?.detail;
  if (!Array.isArray(detail)) return null;
  const items = detail.filter(
    (v): v is Violation => typeof v === "object" && v !== null && "code" in v && "message" in v,
  );
  return items.length ? items : null;
}

function Conclude({
  url,
  assessment: a,
  onDone,
}: {
  url: `/api/${string}`;
  assessment: AssessmentDetail;
  onDone: () => void;
}) {
  const [design, setDesign] = useState<Conclusion>("not_tested");
  const [operating, setOperating] = useState<Conclusion>("not_tested");
  const [designWhy, setDesignWhy] = useState("");
  const [operatingWhy, setOperatingWhy] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [violations, setViolations] = useState<Violation[] | null>(null);
  const eligibility = a.eligibility;

  function hints(kind: TestKind, value: Conclusion): string[] {
    return eligibility?.[kind][value] ?? [];
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setViolations(null);
    api
      .post(`${url}/conclude`, {
        design_conclusion: design,
        design_rationale: designWhy || null,
        operating_conclusion: operating,
        operating_rationale: operatingWhy || null,
      })
      .then(onDone)
      .catch((err: unknown) => {
        const found = violationsOf(err);
        if (found) setViolations(found);
        else setError(errorText(err));
      })
      .finally(() => setBusy(false));
  }

  if (a.caller_is_control_owner) {
    return (
      <Section id="assessment-conclude" title="Conclude">
        <Alert tone="warning">
          Self-assessment: you own this control, so another assessor or owner must conclude it.
        </Alert>
      </Section>
    );
  }
  return (
    <Section id="assessment-conclude" title="Conclude">
      <p className="text-sm text-muted">
        Propose a design and an operating conclusion. The server refuses any conclusion the recorded
        tests and evidence do not support, and says why.
      </p>
      <form aria-label="Conclude assessment" onSubmit={submit} className="mt-3 grid gap-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <SelectField
              label="Design effectiveness"
              required
              value={design}
              onChange={(v) => setDesign(v as Conclusion)}
              options={CONCLUSION_OPTIONS}
            />
            <Hints reasons={hints("design", design)} />
          </div>
          <div>
            <SelectField
              label="Operating effectiveness"
              required
              value={operating}
              onChange={(v) => setOperating(v as Conclusion)}
              options={CONCLUSION_OPTIONS}
            />
            <Hints reasons={hints("operating", operating)} />
          </div>
        </div>
        {design !== "not_tested" && (
          <TextAreaField
            label="Design rationale (at least 20 characters)"
            required
            value={designWhy}
            onChange={setDesignWhy}
          />
        )}
        {operating !== "not_tested" && (
          <TextAreaField
            label="Operating rationale (at least 20 characters)"
            required
            value={operatingWhy}
            onChange={setOperatingWhy}
          />
        )}
        <div>
          <Button type="submit" disabled={busy}>
            Record conclusion
          </Button>
        </div>
        {violations && (
          <Alert tone="danger">
            <p>The conclusion was refused:</p>
            <ul className="mt-1 list-disc pl-5">
              {violations.map((v) => (
                <li key={`${v.kind}-${v.code}`}>
                  {v.kind === "design" ? "Design" : "Operating"}: {v.message}
                </li>
              ))}
            </ul>
          </Alert>
        )}
        <FormError error={error} />
      </form>
    </Section>
  );
}

function Hints({ reasons }: { reasons: string[] }) {
  if (reasons.length === 0) return null;
  return (
    <ul className="mt-1 list-disc pl-5 text-xs text-warning">
      {reasons.map((r) => (
        <li key={r}>Not supported yet: {r}</li>
      ))}
    </ul>
  );
}

const RESULT_OPTIONS = Object.entries(RESULTS) as [TestResult, string][];

const EMPTY_TEST = {
  kind: "design" as TestKind,
  result: "pass" as TestResult,
  procedure: "",
  population_description: "",
  population_size: "",
  sample_size: "1",
  sampling_method: "",
  expected_result: "",
  observed_result: "",
  exceptions_count: "0",
  exceptions_detail: "",
  exception_rationale: "",
  performed_at: "",
};

export interface Bound {
  versionId: string;
  text: string;
}

function AddTest({
  url,
  workspace,
  onAdded,
}: {
  url: `/api/${string}`;
  workspace: Workspace;
  onAdded: () => void;
}) {
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState(EMPTY_TEST);
  const [bound, setBound] = useState<Bound[]>([]);
  const { busy, error, run } = useAction();
  const set = (key: keyof typeof form) => (value: string) => setForm({ ...form, [key]: value });

  if (!adding) {
    return (
      <div className="mt-4">
        <Button variant="secondary" onClick={() => setAdding(true)}>
          Record a test
        </Button>
      </div>
    );
  }

  function submit(e: FormEvent) {
    e.preventDefault();
    void run(() =>
      api.post(`${url}/tests`, {
        ...form,
        population_size: form.population_size ? Number(form.population_size) : null,
        sample_size: Number(form.sample_size),
        exceptions_count: Number(form.exceptions_count),
        evidence_version_ids: bound.map((b) => b.versionId),
      }),
    ).then((ok) => {
      if (ok) {
        setForm(EMPTY_TEST);
        setBound([]);
        setAdding(false);
        onAdded();
      }
    });
  }

  return (
    <form
      aria-label="Record a test"
      onSubmit={submit}
      className="mt-4 grid gap-3 rounded-md border border-border p-4 sm:grid-cols-2"
    >
      <SelectField
        label="Kind"
        required
        value={form.kind}
        onChange={set("kind")}
        options={[
          ["design", "Design"],
          ["operating", "Operating"],
        ]}
      />
      <SelectField
        label="Result"
        required
        value={form.result}
        onChange={set("result")}
        options={RESULT_OPTIONS}
      />
      <div className="sm:col-span-2">
        <TextAreaField
          label="Procedure"
          required
          value={form.procedure}
          onChange={set("procedure")}
        />
      </div>
      <div className="sm:col-span-2">
        <TextField
          label="Population"
          required
          maxLength={4000}
          value={form.population_description}
          onChange={set("population_description")}
        />
      </div>
      <TextField
        label="Population size (optional)"
        value={form.population_size}
        onChange={set("population_size")}
      />
      <TextField
        label="Sample size"
        required
        value={form.sample_size}
        onChange={set("sample_size")}
      />
      <div className="sm:col-span-2">
        <TextField
          label="Sampling method"
          required
          maxLength={4000}
          value={form.sampling_method}
          onChange={set("sampling_method")}
        />
      </div>
      <TextAreaField
        label="Expected result"
        required
        value={form.expected_result}
        onChange={set("expected_result")}
      />
      <TextAreaField
        label="Observed result"
        required
        value={form.observed_result}
        onChange={set("observed_result")}
      />
      <TextField
        label="Exceptions found"
        required
        value={form.exceptions_count}
        onChange={set("exceptions_count")}
      />
      <DateField label="Performed on" value={form.performed_at} onChange={set("performed_at")} />
      {form.result === "pass_with_exceptions" && (
        <>
          <TextAreaField
            label="Exception details"
            required
            value={form.exceptions_detail}
            onChange={set("exceptions_detail")}
          />
          <TextAreaField
            label="Exception rationale (needed for an effective conclusion)"
            value={form.exception_rationale}
            onChange={set("exception_rationale")}
          />
        </>
      )}
      <div className="sm:col-span-2">
        <EvidencePicker
          workspace={workspace}
          bound={bound}
          onAdd={(b) => setBound((list) => [...list.filter((x) => x.versionId !== b.versionId), b])}
          onRemove={(id) => setBound((list) => list.filter((x) => x.versionId !== id))}
        />
      </div>
      <div className="flex gap-2 sm:col-span-2">
        <Button type="submit" disabled={busy}>
          Record test
        </Button>
        <Button variant="secondary" type="button" onClick={() => setAdding(false)}>
          Cancel
        </Button>
      </div>
      <p className="text-xs text-muted sm:col-span-2">
        Test records cannot be edited or removed. Bound files are re-verified against their checksum
        first.
      </p>
      <div className="sm:col-span-2">
        <FormError error={error} />
      </div>
    </form>
  );
}

export function EvidencePicker({
  workspace,
  bound,
  onAdd,
  onRemove,
}: {
  workspace: Workspace;
  bound: Bound[];
  onAdd: (b: Bound) => void;
  onRemove: (versionId: string) => void;
}) {
  const headingId = useId();
  const [evidenceId, setEvidenceId] = useState("");
  const [list] = useResource<Page<Evidence>>(`/api/workspaces/${workspace.id}/evidence?limit=200`);
  return (
    <fieldset aria-labelledby={headingId} className="rounded-sm border border-border p-3">
      <legend id={headingId} className="px-1 text-sm font-medium">
        Bound evidence
      </legend>
      {bound.length > 0 && (
        <ul className="mb-2 space-y-1 text-sm">
          {bound.map((b) => (
            <li key={b.versionId} className="flex items-center gap-2">
              {b.text}
              <button
                type="button"
                className="text-xs underline"
                aria-label={`Unbind ${b.text}`}
                onClick={() => onRemove(b.versionId)}
              >
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      <SelectField
        label="Evidence"
        value={evidenceId}
        onChange={setEvidenceId}
        options={
          list.kind === "ok"
            ? list.data.items
                .filter((e) => e.current_version_no !== null)
                .map((e) => [e.id, `${e.ref} · ${e.title}`])
            : []
        }
      />
      {evidenceId && (
        <VersionChoice
          key={evidenceId}
          url={`/api/workspaces/${workspace.id}/evidence/${evidenceId}`}
          onAdd={onAdd}
        />
      )}
    </fieldset>
  );
}

function VersionChoice({ url, onAdd }: { url: `/api/${string}`; onAdd: (b: Bound) => void }) {
  const [detail] = useResource<EvidenceDetail>(url);
  const [versionId, setVersionId] = useState("");
  if (detail.kind === "loading") return <LoadingRows label="Loading versions" rows={1} />;
  if (detail.kind === "error") return <ErrorState error={detail.error} />;
  const e = detail.data;
  const chosen = versionId || e.versions[0]?.id || "";
  return (
    <div className="mt-2 flex flex-wrap items-end gap-2">
      <SelectField
        label="Version"
        required
        value={chosen}
        onChange={setVersionId}
        options={e.versions.map((v) => [
          v.id,
          `v${String(v.version_no)}${v.has_file ? "" : " (metadata only)"}`,
        ])}
      />
      <Button
        variant="secondary"
        type="button"
        disabled={!chosen}
        onClick={() => {
          const v = e.versions.find((x) => x.id === chosen);
          if (v) onAdd({ versionId: v.id, text: `${e.ref} v${String(v.version_no)} ${e.title}` });
        }}
      >
        Bind version
      </Button>
      {e.freshness === "expired" && (
        <p className="w-full text-xs text-warning">
          This evidence is expired. It cannot support an effective conclusion for a test performed
          after its review date.
        </p>
      )}
    </div>
  );
}

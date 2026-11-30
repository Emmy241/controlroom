import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import {
  api,
  formatTimestamp,
  type Asset,
  type FindingDetail,
  type Page,
  type RemediationDetail,
  type Risk,
  type RiskDetail,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { RemediationState } from "../remediation/badges";
import {
  canEdit,
  DateField,
  FormError,
  OwnerSelect,
  RefLink,
  Section,
  SelectField,
  useAction,
  WithWorkspace,
} from "../register/shared";
import { FindingStatusBadge, SeverityText } from "./badges";

export function FindingDetailPage() {
  const { findingId = "" } = useParams();
  return (
    <WithWorkspace>
      {(w) => <FindingDetailView key={findingId} workspace={w} id={findingId} />}
    </WithWorkspace>
  );
}

/** Tool text is untrusted: it is rendered as plain text only (React escapes it), so URLs,
 * Markdown and markup in it never become links or elements. */
function ToolText({ label, text }: { label: string; text: string }) {
  if (!text) return null;
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd className="whitespace-pre-wrap break-words">{text}</dd>
    </>
  );
}

function FindingDetailView({ workspace, id }: { workspace: Workspace; id: string }) {
  const url = `/api/workspaces/${workspace.id}/findings/${id}` as const;
  const [finding, reload] = useResource<FindingDetail>(url);
  if (finding.kind === "loading") return <LoadingRows label="Loading finding" />;
  if (finding.kind === "error") return <ErrorState error={finding.error} />;
  const f = finding.data;
  const editable = canEdit(workspace);
  return (
    <article aria-labelledby="finding-title">
      <Link to="/settings/imports" className="text-sm underline">
        ← Imports and findings
      </Link>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <h1 id="finding-title" className="text-2xl font-semibold tracking-tight">
          <span className="font-mono text-base text-muted">{f.ref}</span> {f.title}
        </h1>
        <FindingStatusBadge status={f.status_in_source} />
      </div>
      <p className="mt-2 rounded-sm border border-info/30 bg-info/5 px-3 py-2 text-xs text-info">
        <span aria-hidden="true">ⓘ </span>
        {f.severity_note}
      </p>
      <dl className="mt-4 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted">Source</dt>
        <dd>
          {f.source_tool} · rule <span className="font-mono text-xs">{f.rule_id}</span> v
          {f.rule_version}
        </dd>
        <dt className="text-muted">Severity</dt>
        <dd>
          <SeverityText severity={f.severity} /> · confidence {f.confidence}
        </dd>
        <dt className="text-muted">Affects</dt>
        <dd>
          {f.asset_type}: <span className="font-mono text-xs">{f.asset_identifier}</span>
        </dd>
        <dt className="text-muted">Seen</dt>
        <dd>
          first {formatTimestamp(f.first_seen_at)} · last {formatTimestamp(f.last_seen_at)}
        </dd>
        <ToolText label="Observed (tool)" text={f.observed} />
        <ToolText label="Inference (tool)" text={f.inference} />
        <ToolText label="Impact (tool)" text={f.impact} />
        <ToolText label="Remediation hint (tool)" text={f.remediation_hint} />
        <ToolText label="Verification (tool)" text={f.verification} />
        {f.framework_hints.length > 0 && (
          <>
            <dt className="text-muted">Framework hints</dt>
            <dd>
              {f.framework_hints.join(", ")}{" "}
              <span className="text-xs text-muted">(indicative only)</span>
            </dd>
          </>
        )}
      </dl>
      <Links workspace={workspace} url={url} finding={f} editable={editable} onChange={reload} />
      <Section id="finding-remediation" title={`Remediation (${String(f.remediation.length)})`}>
        {f.remediation.length === 0 ? (
          <p className="text-sm text-muted">No action yet.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {f.remediation.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-2">
                <RefLink to={`/remediation/${a.id}`} refId={a.ref} text={a.title} />
                <RemediationState item={a} />
              </li>
            ))}
          </ul>
        )}
        {editable && <CreateRemediation workspace={workspace} url={url} />}
      </Section>
    </article>
  );
}

function Links({
  workspace,
  url,
  finding: f,
  editable,
  onChange,
}: {
  workspace: Workspace;
  url: `/api/${string}`;
  finding: FindingDetail;
  editable: boolean;
  onChange: () => void;
}) {
  const navigate = useNavigate();
  const base = `/api/workspaces/${workspace.id}` as const;
  const [assets] = useResource<Page<Asset>>(`${base}/assets?limit=200`);
  const [risks] = useResource<Page<Risk>>(`${base}/risks?limit=200`);
  const [owner, setOwner] = useState("");
  const [review, setReview] = useState("");
  const { busy, error, run } = useAction();
  const set = (body: Record<string, string | null>) =>
    void run(() => api.patch(url, body)).then((ok) => ok && onChange());
  return (
    <Section id="finding-links" title="Asset and risk">
      <p className="text-sm">
        Asset:{" "}
        {f.asset ? (
          <Link to={`/assets/${f.asset.id}`} className="underline">
            {f.asset.ref} {f.asset.name}
          </Link>
        ) : (
          "not linked"
        )}{" "}
        · Risk:{" "}
        {f.risk ? (
          <Link to={`/risks/${f.risk.id}`} className="underline">
            {f.risk.ref} {f.risk.title}
          </Link>
        ) : (
          <span className="text-warning">not linked</span>
        )}
      </p>
      {editable && assets.kind === "ok" && risks.kind === "ok" && (
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <SelectField
            label="Link to asset"
            value={f.asset?.id ?? ""}
            onChange={(v) => set({ asset_id: v || null })}
            options={assets.data.items.map((a) => [a.id, `${a.ref} · ${a.name}`])}
          />
          <SelectField
            label="Link to risk"
            value={f.risk?.id ?? ""}
            onChange={(v) => set({ risk_id: v || null })}
            options={risks.data.items.map((r) => [r.id, `${r.ref} · ${r.title}`])}
          />
        </div>
      )}
      {editable && !f.risk && (
        <form
          aria-label="Create risk from finding"
          className="mt-4 grid gap-3 rounded-sm border border-border p-3 sm:grid-cols-2"
          onSubmit={(e) => {
            e.preventDefault();
            let created: RiskDetail | null = null;
            void run(async () => {
              created = await api.post<RiskDetail>(`${url}/risk`, {
                owner_user_id: owner,
                review_date: review,
              });
            }).then((ok) => ok && created && navigate(`/risks/${(created as RiskDetail).id}`));
          }}
        >
          <p className="text-xs text-muted sm:col-span-2">
            Creates a draft risk from this finding's text. It is not rated: rate it on the matrix
            yourself.
          </p>
          <OwnerSelect workspace={workspace} value={owner} onChange={setOwner} />
          <DateField label="Review by" value={review} onChange={setReview} />
          <div>
            <Button type="submit" disabled={busy || !owner || !review}>
              Create draft risk
            </Button>
          </div>
        </form>
      )}
      <FormError error={error} />
    </Section>
  );
}

function CreateRemediation({ workspace, url }: { workspace: Workspace; url: `/api/${string}` }) {
  const navigate = useNavigate();
  const [owner, setOwner] = useState("");
  const [due, setDue] = useState("");
  const { busy, error, run } = useAction();
  return (
    <form
      aria-label="Create remediation from finding"
      className="mt-3 grid gap-3 rounded-sm border border-border p-3 sm:grid-cols-2"
      onSubmit={(e) => {
        e.preventDefault();
        let created: RemediationDetail | null = null;
        void run(async () => {
          created = await api.post<RemediationDetail>(`${url}/remediation`, {
            owner_user_id: owner,
            due_date: due,
          });
        }).then(
          (ok) => ok && created && navigate(`/remediation/${(created as RemediationDetail).id}`),
        );
      }}
    >
      <OwnerSelect workspace={workspace} value={owner} onChange={setOwner} />
      <DateField label="Due date" value={due} onChange={setDue} />
      <p className="text-xs text-muted sm:col-span-2">
        A later import that says this is resolved does not close the action; closing still needs
        validation by someone other than its owner.
      </p>
      <div>
        <Button type="submit" disabled={busy || !owner || !due}>
          Create remediation action
        </Button>
      </div>
      <FormError error={error} />
    </form>
  );
}

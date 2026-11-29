import { useState, type FormEvent } from "react";
import {
  api,
  formatTimestamp,
  type Member,
  type MatrixVersion,
  type Rating,
  type RiskDetail,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { FormError, Section, SelectField, TextAreaField, useAction } from "../register/shared";
import { BandBadge, MiniMatrix, RatingLine } from "./MatrixView";

const KIND_LABEL = { inherent: "Inherent", residual: "Residual" } as const;

export function RiskRatings({
  workspace,
  risk,
  editable,
  onChange,
  refreshKey,
}: {
  workspace: Workspace;
  risk: RiskDetail;
  editable: boolean;
  onChange: () => void;
  refreshKey: number;
}) {
  const [matrix] = useResource<MatrixVersion>(`/api/workspaces/${workspace.id}/matrix`);
  const summary = risk.ratings;
  return (
    <Section id="risk-ratings" title="Ratings">
      <p className="mb-3 text-xs text-muted">{summary.ordinal_note}</p>
      <div className="grid gap-3 sm:grid-cols-2">
        {(["inherent", "residual"] as const).map((kind) => (
          <RatingCard
            key={kind}
            kind={kind}
            rating={summary[kind]}
            bands={matrix.kind === "ok" ? matrix.data.bands : []}
            activeVersion={summary.active_matrix_version}
          />
        ))}
      </div>
      <Reduction state={summary.reduction.state} reason={summary.reduction.reason} />
      {matrix.kind === "loading" && <LoadingRows label="Loading matrix" rows={1} />}
      {matrix.kind === "error" && <ErrorState error={matrix.error} />}
      {matrix.kind === "ok" && (
        <>
          <div className="mt-4">
            <MiniMatrix
              matrix={matrix.data}
              inherent={summary.inherent}
              residual={summary.residual}
              caption={`Matrix v${matrix.data.version} (active). I = inherent, R = residual (only ratings made on this version are placed).`}
            />
          </div>
          {editable && (
            <RatingForm workspace={workspace} risk={risk} matrix={matrix.data} onSaved={onChange} />
          )}
        </>
      )}
      <Timeline workspace={workspace} riskId={risk.id} refreshKey={refreshKey} />
    </Section>
  );
}

function RatingCard({
  kind,
  rating,
  bands,
  activeVersion,
}: {
  kind: "inherent" | "residual";
  rating: Rating | null;
  bands: string[];
  activeVersion: number;
}) {
  return (
    <div className="rounded-sm border border-border p-3 text-sm">
      <h3 className="text-sm font-semibold">{KIND_LABEL[kind]}</h3>
      {rating ? (
        <>
          <p className="mt-1">
            <BandBadge band={rating.band} bands={bands} />
          </p>
          <p className="mt-1">
            <RatingLine rating={rating} />
          </p>
          <p className="mt-1 text-xs text-muted">
            Rated on matrix v{rating.matrix_version} · {formatTimestamp(rating.created_at)}
          </p>
          {!rating.on_active_matrix && (
            <p className="mt-1 text-xs font-medium text-warning">
              <span aria-hidden="true">! </span>Re-rate needed: the active matrix is v
              {activeVersion}
            </p>
          )}
          <p className="mt-2 whitespace-pre-wrap text-xs">
            <span className="font-medium">Rationale:</span> {rating.rationale}
          </p>
        </>
      ) : (
        <p className="mt-1 text-muted">Not rated yet.</p>
      )}
    </div>
  );
}

function Reduction({ state, reason }: { state: string; reason: string }) {
  if (state === "unsupported") {
    return (
      <div className="mt-3">
        <Alert tone="warning">Unsupported reduction: {reason}</Alert>
      </div>
    );
  }
  if (state === "unknown") {
    return (
      <div className="mt-3">
        <Alert tone="warning">
          Reduction not yet supported by evidence: {reason} (control status unknown until assessed)
        </Alert>
      </div>
    );
  }
  if (state === "supported") {
    return <p className="mt-3 text-sm text-success">Reduction supported: {reason}</p>;
  }
  return null;
}

function RatingForm({
  workspace,
  risk,
  matrix,
  onSaved,
}: {
  workspace: Workspace;
  risk: RiskDetail;
  matrix: MatrixVersion;
  onSaved: () => void;
}) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({
    kind: "inherent",
    likelihood: "3",
    impact: "3",
    rationale: "",
  });
  const set = (key: keyof typeof form) => (value: string) =>
    setForm((f) => ({ ...f, [key]: value }));
  const band = matrix.cells[Number(form.likelihood) - 1]?.[Number(form.impact) - 1] ?? "";
  async function submit(e: FormEvent) {
    e.preventDefault();
    const ok = await run(() =>
      api.post(`/api/workspaces/${workspace.id}/risks/${risk.id}/ratings`, {
        kind: form.kind,
        likelihood: Number(form.likelihood),
        impact: Number(form.impact),
        rationale: form.rationale,
      }),
    );
    if (ok) {
      setForm((f) => ({ ...f, rationale: "" }));
      onSaved();
    }
  }
  return (
    <form
      aria-label="Add rating"
      onSubmit={(e) => void submit(e)}
      className="mt-4 grid gap-3 rounded-sm border border-border p-3 sm:grid-cols-3"
    >
      <SelectField
        label="Kind"
        required
        value={form.kind}
        onChange={set("kind")}
        options={[
          ["inherent", "Inherent (before controls)"],
          ["residual", "Residual (with current controls)"],
        ]}
      />
      <SelectField
        label="Likelihood"
        required
        value={form.likelihood}
        onChange={set("likelihood")}
        options={matrix.likelihood_levels.map((lv, i) => [String(i + 1), `${i + 1} · ${lv.label}`])}
      />
      <SelectField
        label="Impact"
        required
        value={form.impact}
        onChange={set("impact")}
        options={matrix.impact_levels.map((lv, i) => [String(i + 1), `${i + 1} · ${lv.label}`])}
      />
      <p className="text-sm sm:col-span-3">
        Resulting band on matrix v{matrix.version}: <BandBadge band={band} bands={matrix.bands} />
      </p>
      <div className="sm:col-span-3">
        <TextAreaField
          label="Rationale (at least 20 characters)"
          required
          value={form.rationale}
          onChange={set("rationale")}
        />
      </div>
      <div>
        <Button type="submit" disabled={busy || form.rationale.trim().length < 20}>
          {busy ? "Saving…" : "Add rating"}
        </Button>
      </div>
      <div className="sm:col-span-3">
        <FormError error={error} />
      </div>
    </form>
  );
}

function Timeline({
  workspace,
  riskId,
  refreshKey,
}: {
  workspace: Workspace;
  riskId: string;
  refreshKey: number;
}) {
  // `refreshKey` changes after every save, so the timeline reloads with the risk.
  const [ratings] = useResource<Rating[]>(
    `/api/workspaces/${workspace.id}/risks/${riskId}/ratings?v=${refreshKey}`,
  );
  const [members] = useResource<Member[]>(`/api/workspaces/${workspace.id}/members`);
  const names = new Map(
    members.kind === "ok" ? members.data.map((m) => [m.user_id, m.display_name]) : [],
  );
  if (ratings.kind === "loading") return <LoadingRows label="Loading rating history" rows={1} />;
  if (ratings.kind === "error") return <ErrorState error={ratings.error} />;
  if (ratings.data.length === 0) return null;
  return (
    <div className="mt-4">
      <h3 className="text-sm font-semibold">Rating history</h3>
      <ol aria-label="Rating history" className="mt-1 space-y-2 text-sm">
        {ratings.data.map((r) => (
          <li key={r.id} className="border-l-2 border-border pl-3">
            <div>
              <span className="font-medium">{KIND_LABEL[r.kind]}</span>: <RatingLine rating={r} />{" "}
              <span className="text-xs text-muted">(matrix v{r.matrix_version})</span>
            </div>
            <div className="text-xs text-muted">
              {formatTimestamp(r.created_at)} ·{" "}
              {r.actor_user_id ? (names.get(r.actor_user_id) ?? "former member") : "system"}
            </div>
            <div className="text-xs">{r.rationale}</div>
          </li>
        ))}
      </ol>
    </div>
  );
}

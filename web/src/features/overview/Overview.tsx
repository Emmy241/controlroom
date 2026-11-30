import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  ApiError,
  apiGet,
  formatTimestamp,
  tileHref,
  type OverviewData,
  type Readiness,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { StatusBadge } from "../../components/StatusBadge";
import { ErrorState, LoadingRows } from "../../components/States";
import { CONCLUSIONS } from "../assessments/badges";
import { AcceptanceBadge } from "../remediation/badges";
import { useWorkspace } from "../workspaces/WorkspaceProvider";

type State =
  | { kind: "loading" }
  | { kind: "loaded"; data: Readiness; checkedAt: string }
  | { kind: "error"; message: string };

const CHECK_LABELS: Record<string, string> = {
  database: "Database",
  evidence_store: "Evidence store",
};

const REDUCTION: Record<string, string> = {
  no_reduction: "No reduction",
  supported: "Reduction supported",
  unsupported: "Unsupported reduction",
  unknown: "Reduction not yet judged",
};

export function Overview() {
  const { current } = useWorkspace();
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Overview</h1>
      <p className="mt-1 text-sm text-muted">
        Every figure is computed now from the workspace's records, and each one links to the list it
        counts.
      </p>
      {current && <WorkspaceOverview key={current.id} workspace={current} />}
      <SystemStatus />
    </>
  );
}

function WorkspaceOverview({ workspace }: { workspace: Workspace }) {
  const [overview] = useResource<OverviewData>(`/api/workspaces/${workspace.id}/overview`);
  if (overview.kind === "loading") return <LoadingRows label="Loading the overview" />;
  if (overview.kind === "error") return <ErrorState error={overview.error} />;
  const o = overview.data;
  return (
    <>
      <p className="mt-2 text-xs text-muted">
        {o.workspace}
        {o.is_demo && " · Demo data"} · computed {formatTimestamp(o.generated_at)} ({o.timezone})
      </p>
      <section aria-labelledby="figures-heading" className="mt-4">
        <h2 id="figures-heading" className="sr-only">
          Key figures
        </h2>
        <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {o.tiles.map((t) => (
            <li key={t.key}>
              <Link
                to={tileHref(t)}
                className="block rounded-md border border-border bg-surface p-4 hover:border-accent"
                aria-label={`${t.label}: ${String(t.count)}`}
              >
                <span className="block text-2xl font-semibold">{t.count}</span>
                <span className="text-sm text-muted">{t.label}</span>
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <section
        aria-labelledby="top-risks-heading"
        className="mt-6 rounded-md border border-border bg-surface p-5"
      >
        <h2 id="top-risks-heading" className="text-base font-semibold">
          Top risks by residual band
        </h2>
        {o.top_risks.length === 0 ? (
          <p className="mt-2 text-sm text-muted">No open risk has a residual rating yet.</p>
        ) : (
          <ol className="mt-3 space-y-2 text-sm">
            {o.top_risks.map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-2">
                <Link to={`/risks/${r.id}`} className="underline">
                  <span className="font-mono text-xs">{r.ref}</span> {r.title}
                </Link>
                <span className="text-xs text-muted">{r.residual}</span>
                {r.reduction === "unsupported" && (
                  <StatusBadge tone="danger" label={REDUCTION.unsupported ?? ""} />
                )}
                {r.acceptance !== "none" && <AcceptanceBadge state={r.acceptance} />}
              </li>
            ))}
          </ol>
        )}
        <p className="mt-3 text-xs text-muted">
          Ratings are ordinal judgements on a configured scale, not probabilities.
        </p>
      </section>

      <section
        aria-labelledby="effectiveness-heading"
        className="mt-6 rounded-md border border-border bg-surface p-5"
      >
        <h2 id="effectiveness-heading" className="text-base font-semibold">
          Control effectiveness (current)
        </h2>
        <dl className="mt-3 grid grid-cols-2 gap-2 text-sm sm:grid-cols-4">
          {(Object.keys(CONCLUSIONS) as (keyof typeof CONCLUSIONS)[]).map((state) => (
            <div key={state}>
              <dt className="text-muted">{CONCLUSIONS[state]}</dt>
              <dd>
                <Link to={`/controls?effectiveness=${state}`} className="text-lg underline">
                  {o.controls_effectiveness[state]}
                </Link>
              </dd>
            </div>
          ))}
        </dl>
        <p className="mt-3 text-xs text-muted">{o.effectiveness_note}</p>
      </section>
    </>
  );
}

function SystemStatus() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    apiGet<Readiness>("/api/readyz", controller.signal)
      .then((data) => setState({ kind: "loaded", data, checkedAt: new Date().toISOString() }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const ref = err instanceof ApiError && err.requestId ? ` (reference ${err.requestId})` : "";
        setState({ kind: "error", message: `The API could not be reached${ref}.` });
      });
    return () => controller.abort();
  }, []);

  return (
    <section
      aria-labelledby="status-heading"
      className="mt-6 rounded-md border border-border bg-surface p-5"
    >
      <h2 id="status-heading" className="text-base font-semibold">
        System status
      </h2>
      <div className="mt-3" aria-live="polite">
        {state.kind === "loading" && (
          <div
            className="h-5 w-48 animate-pulse rounded-sm bg-surface-muted"
            role="status"
            aria-label="Checking system status"
          />
        )}
        {state.kind === "error" && <StatusBadge tone="danger" label={state.message} />}
        {state.kind === "loaded" && (
          <dl className="space-y-2 text-sm">
            {Object.entries(state.data.checks).map(([name, result]) => (
              <div key={name} className="flex items-center gap-3">
                <dt className="w-32 text-muted">{CHECK_LABELS[name] ?? name}</dt>
                <dd>
                  <StatusBadge
                    tone={result === "ok" ? "success" : "danger"}
                    label={result === "ok" ? "Available" : "Unavailable"}
                  />
                </dd>
              </div>
            ))}
            <div className="pt-1 text-xs text-muted">
              Checked {formatTimestamp(state.checkedAt)}
            </div>
          </dl>
        )}
      </div>
    </section>
  );
}

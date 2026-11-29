import { useState, type FormEvent } from "react";
import {
  api,
  formatTimestamp,
  type Level,
  type MatrixVersion,
  type Workspace,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Button } from "../../components/Button";
import { ErrorState, LoadingRows } from "../../components/States";
import { FormError, useAction } from "../register/shared";
import { can } from "../workspaces/WorkspaceProvider";
import { MiniMatrix } from "./MatrixView";

const input = "w-full rounded-sm border border-border bg-surface px-2 py-1 text-xs";

export function MatrixSettings({ workspace }: { workspace: Workspace }) {
  const [versions, reload] = useResource<MatrixVersion[]>(
    `/api/workspaces/${workspace.id}/matrix/versions`,
  );
  const [editing, setEditing] = useState(false);
  const activate = useAction();
  const owner = can(workspace, "governance.decide");
  return (
    <section
      aria-labelledby="matrix-heading"
      className="mt-6 rounded-md border border-border bg-surface p-5"
    >
      <h2 id="matrix-heading" className="text-base font-semibold">
        Risk matrix
      </h2>
      {versions.kind === "loading" && <LoadingRows label="Loading matrix" rows={2} />}
      {versions.kind === "error" && <ErrorState error={versions.error} />}
      {versions.kind === "ok" &&
        (() => {
          const active = versions.data.find((v) => v.is_active);
          if (!active) return null;
          return (
            <>
              <p className="mt-1 text-sm text-muted">{active.ordinal_note}</p>
              <div className="mt-3">
                <MiniMatrix matrix={active} caption={`Active: version ${active.version}`} />
              </div>
              <div className="mt-3 grid gap-3 text-xs sm:grid-cols-2">
                <Levels title="Likelihood" levels={active.likelihood_levels} />
                <Levels title="Impact" levels={active.impact_levels} />
              </div>
              <h3 className="mt-4 text-sm font-semibold">Versions</h3>
              <ul className="mt-1 space-y-1 text-sm">
                {versions.data.map((v) => (
                  <li key={v.id} className="flex items-center gap-2">
                    <span>
                      Version {v.version} · {formatTimestamp(v.created_at)} · bands{" "}
                      {v.bands.join(", ")}
                    </span>
                    {v.is_active ? (
                      <span className="text-xs font-medium text-success">Active</span>
                    ) : (
                      owner && (
                        <button
                          type="button"
                          className="text-xs underline"
                          disabled={activate.busy}
                          onClick={() =>
                            void activate
                              .run(() =>
                                api.post(
                                  `/api/workspaces/${workspace.id}/matrix/versions/${v.id}/activate`,
                                ),
                              )
                              .then((ok) => ok && reload())
                          }
                        >
                          Make active
                        </button>
                      )
                    )}
                  </li>
                ))}
              </ul>
              <FormError error={activate.error} />
              <p className="mt-2 text-xs text-muted">
                Versions are never edited. Existing ratings keep the version they were made on and
                show "re-rate needed" until re-rated.
              </p>
              {owner && !editing && (
                <div className="mt-3">
                  <Button variant="secondary" onClick={() => setEditing(true)}>
                    New version…
                  </Button>
                </div>
              )}
              {owner && editing && (
                <MatrixEditor
                  workspace={workspace}
                  base={active}
                  onDone={(saved) => {
                    setEditing(false);
                    if (saved) reload();
                  }}
                />
              )}
            </>
          );
        })()}
    </section>
  );
}

function Levels({ title, levels }: { title: string; levels: Level[] }) {
  return (
    <div>
      <h4 className="font-medium">{title}</h4>
      <ol className="mt-1 space-y-0.5">
        {levels.map((lv, i) => (
          <li key={lv.label}>
            {i + 1} · <span className="font-medium">{lv.label}</span>: {lv.description}
          </li>
        ))}
      </ol>
    </div>
  );
}

function MatrixEditor({
  workspace,
  base,
  onDone,
}: {
  workspace: Workspace;
  base: MatrixVersion;
  onDone: (saved: boolean) => void;
}) {
  const { busy, error, run } = useAction();
  const [likelihood, setLikelihood] = useState<Level[]>(
    base.likelihood_levels.map((l) => ({ ...l })),
  );
  const [impact, setImpact] = useState<Level[]>(base.impact_levels.map((l) => ({ ...l })));
  const [bands, setBands] = useState(base.bands.join(", "));
  const [cells, setCells] = useState<string[][]>(base.cells.map((row) => [...row]));
  const bandList = bands
    .split(",")
    .map((b) => b.trim())
    .filter(Boolean);

  function updateLevel(axis: "l" | "i", index: number, field: keyof Level, value: string) {
    const setter = axis === "l" ? setLikelihood : setImpact;
    setter((levels) => levels.map((lv, i) => (i === index ? { ...lv, [field]: value } : lv)));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const ok = await run(() =>
      api.post(`/api/workspaces/${workspace.id}/matrix/versions`, {
        likelihood_levels: likelihood,
        impact_levels: impact,
        bands: bandList,
        cells,
        activate: true,
      }),
    );
    if (ok) onDone(true);
  }

  return (
    <form
      aria-label="New matrix version"
      onSubmit={(e) => void submit(e)}
      className="mt-4 space-y-4"
    >
      <div className="grid gap-3 sm:grid-cols-2">
        {(
          [
            ["l", "Likelihood levels", likelihood],
            ["i", "Impact levels", impact],
          ] as const
        ).map(([axis, title, levels]) => (
          <fieldset key={axis} className="space-y-1">
            <legend className="text-sm font-medium">{title}</legend>
            {levels.map((lv, idx) => (
              <div key={idx} className="grid grid-cols-[2rem_8rem_1fr] items-center gap-1">
                <span className="text-xs text-muted">{idx + 1}</span>
                <input
                  aria-label={`${title} ${idx + 1} label`}
                  className={input}
                  maxLength={40}
                  value={lv.label}
                  onChange={(e) => updateLevel(axis, idx, "label", e.target.value)}
                />
                <input
                  aria-label={`${title} ${idx + 1} description`}
                  className={input}
                  maxLength={300}
                  value={lv.description}
                  onChange={(e) => updateLevel(axis, idx, "description", e.target.value)}
                />
              </div>
            ))}
          </fieldset>
        ))}
      </div>
      <div>
        <label className="block text-sm font-medium" htmlFor="matrix-bands">
          Bands, lowest first (3–5, comma-separated)
        </label>
        <input
          id="matrix-bands"
          className={`${input} mt-1 max-w-md`}
          value={bands}
          onChange={(e) => setBands(e.target.value)}
        />
      </div>
      <div className="overflow-x-auto">
        <table className="text-xs">
          <caption className="text-left text-sm font-medium">Band per cell</caption>
          <thead>
            <tr>
              <th scope="col" className="p-1 text-left">
                L ↓ / I →
              </th>
              {impact.map((_, i) => (
                <th key={i} scope="col" className="p-1">
                  {i + 1}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {[4, 3, 2, 1, 0].map((l) => (
              <tr key={l}>
                <th scope="row" className="p-1 text-left">
                  {l + 1} {likelihood[l]?.label}
                </th>
                {[0, 1, 2, 3, 4].map((i) => (
                  <td key={i} className="p-1">
                    <select
                      aria-label={`Band for likelihood ${l + 1}, impact ${i + 1}`}
                      className={input}
                      value={cells[l]?.[i] ?? ""}
                      onChange={(e) =>
                        setCells((rows) =>
                          rows.map((row, r) =>
                            r === l ? row.map((c, ci) => (ci === i ? e.target.value : c)) : row,
                          ),
                        )
                      }
                    >
                      {!bandList.includes(cells[l]?.[i] ?? "") && (
                        <option value={cells[l]?.[i] ?? ""}>{cells[l]?.[i]} (not a band)</option>
                      )}
                      {bandList.map((b) => (
                        <option key={b} value={b}>
                          {b}
                        </option>
                      ))}
                    </select>
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-muted">
        Bands must never decrease as likelihood or impact rises. The new version becomes active.
      </p>
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>
          {busy ? "Saving…" : "Create and activate version"}
        </Button>
        <Button variant="secondary" onClick={() => onDone(false)}>
          Cancel
        </Button>
      </div>
      <FormError error={error} />
    </form>
  );
}

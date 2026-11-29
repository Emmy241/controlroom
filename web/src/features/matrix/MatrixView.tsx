import type { MatrixVersion, Rating } from "../../api/client";

/** A band name with its position in the scale, so meaning never depends on colour. */
export function BandBadge({ band, bands }: { band: string; bands: string[] }) {
  const rank = bands.indexOf(band);
  const tone =
    rank < 0
      ? "border-border bg-surface-muted text-muted"
      : rank === bands.length - 1
        ? "border-danger/40 bg-danger/10 text-danger"
        : rank >= bands.length - 2
          ? "border-warning/40 bg-warning/10 text-warning"
          : "border-border bg-surface-muted text-ink";
  return (
    <span className={`inline-flex rounded-sm border px-2 py-0.5 text-xs font-semibold ${tone}`}>
      {band}
      {rank >= 0 && (
        <span className="ml-1 font-normal text-muted">
          ({rank + 1}/{bands.length})
        </span>
      )}
    </span>
  );
}

/** "Likelihood 4 (Likely) × Impact 3 (Moderate) → High": ordinal, never a product. */
export function RatingLine({ rating }: { rating: Rating }) {
  return (
    <span>
      Likelihood {rating.likelihood} ({rating.likelihood_label}) × Impact {rating.impact} (
      {rating.impact_label}) → <strong>{rating.band}</strong>
    </span>
  );
}

/** 5×5 grid, likelihood rising upwards. Marks are text ("I", "R"), not colour alone. */
export function MiniMatrix({
  matrix,
  inherent,
  residual,
  caption,
}: {
  matrix: MatrixVersion;
  inherent?: Rating | null;
  residual?: Rating | null;
  caption: string;
}) {
  const marks = (l: number, i: number) => {
    const out: string[] = [];
    if (inherent && inherent.on_active_matrix && inherent.likelihood === l && inherent.impact === i)
      out.push("I");
    if (residual && residual.on_active_matrix && residual.likelihood === l && residual.impact === i)
      out.push("R");
    return out;
  };
  return (
    <div className="overflow-x-auto">
      <table className="border-collapse text-xs">
        <caption className="mb-1 text-left text-xs text-muted">{caption}</caption>
        <thead>
          <tr>
            <th scope="col" className="p-1 text-left font-medium text-muted">
              Likelihood ↓ / Impact →
            </th>
            {matrix.impact_levels.map((lv, i) => (
              <th key={lv.label} scope="col" className="p-1 font-medium" title={lv.description}>
                {i + 1} {lv.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {[...matrix.likelihood_levels].reverse().map((lv, idx) => {
            const l = matrix.likelihood_levels.length - idx;
            return (
              <tr key={lv.label}>
                <th scope="row" className="p-1 text-left font-medium" title={lv.description}>
                  {l} {lv.label}
                </th>
                {matrix.impact_levels.map((_, i) => {
                  const band = matrix.cells[l - 1]?.[i] ?? "";
                  const m = marks(l, i + 1);
                  return (
                    <td key={i} className="border border-border p-1 text-center">
                      <BandBadge band={band} bands={matrix.bands} />
                      {m.length > 0 && (
                        <span
                          className="ml-1 font-bold"
                          aria-label={m
                            .map((x) => (x === "I" ? "inherent" : "residual"))
                            .join(" and ")}
                        >
                          {m.join("+")}
                        </span>
                      )}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

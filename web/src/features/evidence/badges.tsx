import type { Freshness, Integrity } from "../../api/client";
import { StatusBadge } from "../../components/StatusBadge";

export const SOURCE_KINDS: Record<string, string> = {
  system_export: "System export",
  screenshot: "Screenshot",
  document: "Document",
  attestation: "Attestation",
  tool_report: "Tool report",
};

export const FRESHNESS: Record<Freshness, string> = {
  current: "Current",
  due_soon: "Due soon",
  expired: "Expired",
};

/** Freshness is computed by the server from the review date, in the workspace's timezone. */
export function FreshnessBadge({ state, days }: { state: Freshness; days: number }) {
  if (state === "expired") {
    const ago = -days;
    return (
      <StatusBadge
        tone="danger"
        label={`Expired ${ago === 1 ? "1 day" : `${String(ago)} days`} ago`}
      />
    );
  }
  if (state === "due_soon") {
    const left = days === 0 ? "review today" : `${String(days)} days left`;
    return <StatusBadge tone="neutral" label={`Due soon · ${left}`} />;
  }
  return <StatusBadge tone="success" label="Current" />;
}

const INTEGRITY: Record<Integrity, { tone: "success" | "danger" | "neutral"; label: string }> = {
  verified: { tone: "success", label: "Checksum verified" },
  integrity_failed: { tone: "danger", label: "Integrity check failed" },
  unverified: { tone: "neutral", label: "Not verified yet" },
  no_file: { tone: "neutral", label: "Metadata only" },
};

export function IntegrityBadge({ state }: { state: Integrity }) {
  const { tone, label } = INTEGRITY[state];
  return <StatusBadge tone={tone} label={label} />;
}

export function formatBytes(size: number): string {
  if (size < 1024) return `${String(size)} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

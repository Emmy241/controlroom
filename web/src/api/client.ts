/**
 * Typed API client. Same-origin only: the session cookie is HttpOnly and sent by the browser,
 * so no session token ever touches JavaScript. The CSRF token is held in memory only (never
 * in localStorage/sessionStorage) and attached to state-changing requests.
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
    readonly requestId: string | null,
    readonly retryAfter: number | null = null,
    /** Parsed error body, when the server sent one. */
    readonly data: unknown = null,
  ) {
    super(detail);
    this.name = "ApiError";
  }
}

const DEFAULT_TIMEOUT_MS = 10_000;

let csrfToken: string | null = null;
let onUnauthenticated: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

/** Called when any request returns 401 (session expired or revoked). */
export function setUnauthenticatedHandler(handler: (() => void) | null): void {
  onUnauthenticated = handler;
}

type Method = "GET" | "POST" | "PATCH" | "DELETE";

function describe(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return "Some fields are invalid. Check the form and try again.";
  }
  return `Request failed (${status})`;
}

async function request<T>(
  method: Method,
  path: `/api/${string}`,
  body?: unknown,
  options: {
    signal?: AbortSignal;
    allowStatus?: number[];
    skipAuthHandler?: boolean;
  } = {},
): Promise<T> {
  const timeout = AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  const resp = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: options.signal ? AbortSignal.any([options.signal, timeout]) : timeout,
  });

  if (resp.status === 204) return undefined as T;
  const data: unknown = await resp.json().catch(() => null);
  if (resp.ok || options.allowStatus?.includes(resp.status)) return data as T;

  if (resp.status === 401 && !options.skipAuthHandler) onUnauthenticated?.();
  const retry = resp.headers.get("retry-after");
  throw new ApiError(
    resp.status,
    describe(data, resp.status),
    resp.headers.get("x-request-id"),
    retry ? Number(retry) : null,
    data,
  );
}

/**
 * Uploads a file as the raw request body (the API streams it and enforces the size cap; there
 * is no multipart parsing). The filename travels as a query parameter and is metadata only.
 */
async function upload<T>(path: `/api/${string}`, file: Blob, filename: string): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/octet-stream",
  };
  if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const resp = await fetch(`${path}?filename=${encodeURIComponent(filename)}`, {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: file,
    signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
  });
  const data: unknown = await resp.json().catch(() => null);
  if (resp.ok) return data as T;
  if (resp.status === 401) onUnauthenticated?.();
  const detail =
    resp.status === 413 ? "The file is larger than the 10 MB limit." : describe(data, resp.status);
  throw new ApiError(resp.status, detail, resp.headers.get("x-request-id"), null, data);
}

const UPLOAD_TIMEOUT_MS = 120_000;

/** A findings file as the raw request body (JSON, at most 2 MB). Query parameters go in `path`. */
async function sendFindings<T>(path: `/api/${string}`, file: Blob): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": "application/json",
  };
  if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const resp = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: file,
    signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
  });
  const data: unknown = await resp.json().catch(() => null);
  if (resp.ok) return data as T;
  if (resp.status === 401) onUnauthenticated?.();
  const detail =
    resp.status === 413 ? "The file is larger than the 2 MB limit." : describe(data, resp.status);
  throw new ApiError(resp.status, detail, resp.headers.get("x-request-id"), null, data);
}

export const api = {
  upload,
  sendFindings,
  get: <T>(path: `/api/${string}`, signal?: AbortSignal) =>
    request<T>("GET", path, undefined, signal ? { signal } : {}),
  post: <T>(path: `/api/${string}`, body?: unknown) => request<T>("POST", path, body),
  patch: <T>(path: `/api/${string}`, body: unknown) => request<T>("PATCH", path, body),
  delete: (path: `/api/${string}`, body?: unknown) => request<undefined>("DELETE", path, body),
  raw: request,
};

/** Kept for the readiness probe, which returns a typed body with 503. */
export function apiGet<T>(path: `/api/${string}`, signal?: AbortSignal): Promise<T> {
  return request<T>("GET", path, undefined, {
    allowStatus: [503],
    skipAuthHandler: true,
    ...(signal ? { signal } : {}),
  });
}

// --- API types (mirror app/schemas.py) ---------------------------------------------------

export type WorkspaceRole = "viewer" | "contributor" | "assessor" | "owner";

export interface User {
  id: string;
  email: string;
  display_name: string;
}

export interface SessionInfo {
  user: User;
  csrf_token: string;
  expires_at: string;
}

export interface Workspace {
  id: string;
  name: string;
  slug: string;
  is_demo: boolean;
  timezone?: string;
  created_at: string;
  my_role: WorkspaceRole;
  my_permissions: string[];
}

export interface Member {
  user_id: string;
  email: string;
  display_name: string;
  role: WorkspaceRole;
  added_at: string;
}

export interface AuditEvent {
  id: string;
  occurred_at: string;
  actor_type: "user" | "system";
  actor_id: string | null;
  action: string;
  outcome: "success" | "denied" | "failure";
  resource_type: string | null;
  resource_id: string | null;
  correlation_id: string | null;
  details: Record<string, unknown>;
}

/** Dry-run result of a destructive action (ADR-007). */
export interface RemovalPreview {
  impact: Record<string, unknown>;
  confirm_token: string;
  expires_at: string;
  confirm_with: string;
}

export interface Readiness {
  status: "ready" | "unavailable";
  checks: Record<string, "ok" | "fail">;
}

export function formatTimestamp(iso: string): string {
  // dateStyle/timeStyle cannot be combined with timeZoneName (throws), so list fields.
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
  });
}

// --- The register (M2) ---------------------------------------------------------------------

export type AssetKind =
  "business_service" | "application" | "data_store" | "infrastructure" | "third_party";
export type Classification = "public" | "internal" | "confidential" | "restricted";
export type Treatment = "mitigate" | "accept" | "transfer" | "avoid";
export type RiskStatus = "draft" | "open" | "accepted" | "closed";
export type ControlType = "preventive" | "detective" | "corrective";
export type ControlNature = "manual" | "automated" | "hybrid";
export type ControlFrequency =
  "continuous" | "per_event" | "daily" | "weekly" | "monthly" | "quarterly" | "annually";
export type ControlStatus = "active" | "retired";

export interface Page<T> {
  items: T[];
  total: number;
}

export interface Owner {
  user_id: string;
  display_name: string;
  is_member: boolean;
}

interface RegisterEntity {
  id: string;
  ref: string;
  owner: Owner;
  archived_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AssetBrief {
  id: string;
  ref: string;
  name: string;
  kind: AssetKind;
  archived: boolean;
}

export interface RiskBrief {
  id: string;
  ref: string;
  title: string;
  status: RiskStatus;
  archived: boolean;
}

export interface ControlBrief {
  id: string;
  ref: string;
  title: string;
  status: ControlStatus;
  archived: boolean;
}

export interface Asset extends RegisterEntity {
  kind: AssetKind;
  name: string;
  description: string;
  classification: Classification;
  criticality: number;
}

export interface AssetDetail extends Asset {
  depends_on: AssetBrief[];
  depended_on_by: AssetBrief[];
  risks: RiskBrief[];
  findings: FindingBrief[];
}

export interface Risk extends RegisterEntity {
  title: string;
  scenario: string;
  threat: string;
  vulnerability: string;
  impact_description: string;
  treatment: Treatment;
  status: RiskStatus;
  review_date: string;
  inherent_band: string | null;
  residual_band: string | null;
  /** Derived: only `active` means the risk is accepted. */
  acceptance: AcceptanceSummary;
}

export interface RiskDetail extends Risk {
  assets: AssetBrief[];
  controls: (ControlBrief & { note: string; effectiveness: Effectiveness })[];
  ratings: RatingsSummary;
  acceptances: Acceptance[];
  remediation: Remediation[];
  acceptance_max_days: number;
  findings: FindingBrief[];
}

export interface RiskHistoryEntry {
  field: string;
  before: string | null;
  after: string | null;
  actor_user_id: string | null;
  changed_at: string;
}

export interface Control extends RegisterEntity {
  title: string;
  statement: string;
  objective: string;
  type: ControlType;
  nature: ControlNature;
  frequency: ControlFrequency;
  status: ControlStatus;
  /** Derived by the server from concluded assessments (ADR-005); never an input. */
  effectiveness: Effectiveness;
}

export interface FrameworkRef {
  id: number;
  framework: "NIST-CSF" | "ISO27001";
  framework_version: string;
  ref_id: string;
  label: string;
}

export interface Mapping {
  id: string;
  framework_ref: FrameworkRef;
  rationale: string;
}

export interface ControlDetail extends Control {
  mappings: Mapping[];
  mapping_disclaimer: string;
  risks: RiskBrief[];
  assessments: AssessmentBrief[];
  effectiveness_note: string;
  remediation: Remediation[];
}

// --- Risk matrix and ratings (M3) ----------------------------------------------------------

export interface Level {
  label: string;
  description: string;
}

export interface MatrixVersion {
  id: string;
  version: number;
  likelihood_levels: Level[];
  impact_levels: Level[];
  bands: string[];
  cells: string[][];
  is_active: boolean;
  created_at: string;
  ordinal_note: string;
}

export type RatingKind = "inherent" | "residual";

export interface Rating {
  id: string;
  kind: RatingKind;
  likelihood: number;
  likelihood_label: string;
  impact: number;
  impact_label: string;
  band: string;
  rationale: string;
  matrix_version: number;
  on_active_matrix: boolean;
  actor_user_id: string | null;
  created_at: string;
}

export interface RatingsSummary {
  inherent: Rating | null;
  residual: Rating | null;
  reduction: {
    state: "no_reduction" | "supported" | "unsupported" | "unknown";
    reason: string;
  };
  active_matrix_version: number;
  ordinal_note: string;
}

// --- Evidence (M4) -------------------------------------------------------------------------

export type SourceKind =
  "system_export" | "screenshot" | "document" | "attestation" | "tool_report";
export type Freshness = "current" | "due_soon" | "expired";
export type Integrity = "unverified" | "verified" | "integrity_failed" | "no_file";

export interface Evidence {
  id: string;
  ref: string;
  title: string;
  description: string;
  source: string;
  source_kind: SourceKind;
  owner: Owner;
  collected_at: string;
  review_by: string;
  confidentiality: Classification;
  freshness: Freshness;
  days_to_review: number;
  current_version_no: number | null;
  integrity: Integrity;
  created_at: string;
  updated_at: string;
}

export interface EvidenceVersion {
  id: string;
  version_no: number;
  has_file: boolean;
  original_filename: string | null;
  media_type: string | null;
  size_bytes: number | null;
  sha256: string | null;
  note: string | null;
  uploaded_by: string | null;
  uploaded_at: string;
  integrity: Integrity;
  can_download: boolean;
}

export interface Verification {
  id: string;
  version_id: string;
  version_no: number;
  result: "match" | "mismatch" | "missing";
  expected_sha256: string;
  computed_sha256: string | null;
  actor_user_id: string | null;
  verified_at: string;
}

export interface EvidenceDetail extends Evidence {
  versions: EvidenceVersion[];
  verifications: Verification[];
  can_download_files: boolean;
  integrity_note: string;
  timezone: string;
  used_by: EvidenceUse[];
}

export interface EvidenceUse {
  assessment_id: string;
  assessment_ref: string;
  assessment_status: AssessmentStatus;
  test_ref: string;
  version_no: number;
}

/** Dry-run result of a deletion (ADR-007). A blocked deletion has reasons and no token. */
export interface DeletePreview {
  impact: Record<string, unknown> & { blocking_reasons?: string[] };
  confirm_token: string | null;
  expires_at: string | null;
  confirm_with: string;
}

// --- Assessments, test records and derived effectiveness (M5) ------------------------------

export type Conclusion = "not_tested" | "ineffective" | "partially_effective" | "effective";
export type AssessmentStatus = "planned" | "in_progress" | "concluded";
export type TestKind = "design" | "operating";
export type TestResult = "pass" | "pass_with_exceptions" | "fail" | "not_performed";

export interface Effectiveness {
  state: Conclusion;
  reason:
    | "never_assessed"
    | "expired"
    | "integrity_failed"
    | "operating_not_tested"
    | "concluded_not_tested"
    | null;
  /** The server's wording; a not-tested control never reads as effective. */
  label: string;
  design: Conclusion;
  operating: Conclusion;
  with_exceptions: boolean;
  assessment_ref: string | null;
  valid_until: string | null;
}

export interface AssessmentBrief {
  id: string;
  ref: string;
  period_start: string;
  period_end: string;
  status: AssessmentStatus;
  design_conclusion: Conclusion;
  operating_conclusion: Conclusion;
  with_exceptions: boolean;
  valid_until: string | null;
  expired: boolean;
  integrity: "ok" | "integrity_failed";
}

export interface Assessment extends AssessmentBrief {
  control: ControlBrief;
  assessor: Owner;
  concluded_at: string | null;
  concluded_by: string | null;
  test_count: number;
  created_at: string;
  updated_at: string;
}

export interface BoundEvidence {
  evidence_id: string;
  evidence_ref: string;
  evidence_title: string;
  version_id: string;
  version_no: number;
  has_file: boolean;
  sha256_at_binding: string | null;
  freshness: Freshness;
  expired_at_performance: boolean;
  integrity: Integrity;
}

export interface TestRecord {
  id: string;
  ref: string;
  kind: TestKind;
  procedure: string;
  population_description: string;
  population_size: number | null;
  sample_size: number;
  sampling_method: string;
  expected_result: string;
  observed_result: string;
  exceptions_count: number;
  exceptions_detail: string;
  exception_rationale: string;
  result: TestResult;
  performed_by: Owner;
  performed_at: string;
  created_at: string;
  evidence: BoundEvidence[];
}

export interface AssessmentDetail extends Assessment {
  design_rationale: string | null;
  operating_rationale: string | null;
  control_owner: Owner;
  tests: TestRecord[];
  /** While open: per kind and conclusion, the reasons it is not supported (empty = allowed). */
  eligibility: Record<TestKind, Record<Conclusion, string[]>> | null;
  caller_is_control_owner: boolean;
  effectiveness_note: string;
}

/** A refused conclusion (422): every reason, per kind. */
export interface Violation {
  kind: TestKind;
  code: string;
  message: string;
}

// --- Remediation and risk acceptance (M6) --------------------------------------------------

export type RemediationStatus =
  "open" | "in_progress" | "ready_for_validation" | "closed" | "cancelled";

export interface Remediation {
  id: string;
  ref: string;
  title: string;
  description: string;
  risk: RiskBrief | null;
  control: ControlBrief | null;
  finding: FindingBrief | null;
  owner: Owner;
  due_date: string;
  status: RemediationStatus;
  /** Derived by the server in the workspace's timezone. */
  overdue: boolean;
  days_overdue: number;
  validated_by: string | null;
  validated_at: string | null;
  allowed_moves: RemediationStatus[];
  created_at: string;
  updated_at: string;
}

export interface ValidationEvidence {
  evidence_id: string;
  evidence_ref: string;
  evidence_title: string;
  version_id: string;
  version_no: number;
  has_file: boolean;
  sha256_at_binding: string | null;
  integrity: Integrity;
}

export interface RemediationDetail extends Remediation {
  validation_note: string | null;
  validation_evidence: ValidationEvidence[];
  caller_is_owner: boolean;
  timezone: string;
}

export type AcceptanceState =
  "requested" | "active" | "rejected" | "revoked" | "withdrawn" | "superseded" | "expired";

export interface AcceptanceSummary {
  state: AcceptanceState | "none";
  ref: string | null;
  expires_on: string | null;
}

export interface Acceptance {
  id: string;
  ref: string;
  risk: RiskBrief;
  requested_by: Owner;
  approver: Owner;
  rationale: string;
  expires_on: string;
  status: "requested" | "approved" | "rejected" | "revoked" | "withdrawn";
  /** Derived: adds `active`, `expired` (past its expiry) and `superseded` (re-rated). */
  state: AcceptanceState;
  bound_band: string | null;
  decided_at: string | null;
  decision_note: string | null;
  revoked_at: string | null;
  revoke_note: string | null;
  requested_at: string;
  can_decide: boolean;
  can_revoke: boolean;
  can_withdraw: boolean;
}

// --- Overview and reports (M7) -------------------------------------------------------------

export interface Tile {
  key: string;
  label: string;
  count: number;
  /** The filtered list this figure links to; it returns exactly `count` items. */
  list: "risks" | "controls" | "evidence" | "remediation";
  filter: Record<string, string>;
}

export interface TopRisk {
  id: string;
  ref: string;
  title: string;
  inherent_band: string | null;
  residual_band: string;
  residual: string;
  reduction: "no_reduction" | "supported" | "unsupported" | "unknown";
  acceptance: AcceptanceState | "none";
}

export interface OverviewData {
  workspace: string;
  is_demo: boolean;
  timezone: string;
  generated_at: string;
  today: string;
  tiles: Tile[];
  top_risks: TopRisk[];
  controls_effectiveness: Record<Conclusion, number>;
  effectiveness_note: string;
}

export function tileHref(tile: Tile): string {
  return `/${tile.list}?${new URLSearchParams(tile.filter).toString()}`;
}

// --- Imported findings (M8) ----------------------------------------------------------------

export type FindingStatus = "open" | "resolved" | "not_retested";
export type ToolSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface FindingBrief {
  id: string;
  ref: string;
  title: string;
  source_tool: string;
  status_in_source: FindingStatus;
}

export interface Finding {
  id: string;
  ref: string;
  source_tool: string;
  source_key: string;
  rule_id: string;
  rule_version: string;
  title: string;
  /** The tool's technical severity, never a business risk rating. */
  severity: ToolSeverity;
  confidence: "low" | "medium" | "high";
  status_in_source: FindingStatus;
  asset_type: string;
  asset_identifier: string;
  asset_display: string;
  asset: AssetBrief | null;
  risk: RiskBrief | null;
  first_seen_at: string;
  last_seen_at: string;
  status_changed_at: string;
}

/** Untrusted text from a tool: always rendered as plain text, never as links or markup. */
export interface FindingDetail extends Finding {
  observed: string;
  inference: string;
  impact: string;
  remediation_hint: string;
  verification: string;
  framework_hints: string[];
  remediation: Remediation[];
  severity_note: string;
}

export interface ImportPreview {
  tool: string;
  input_format: string;
  format_version: string;
  run_id: string;
  generated_at: string;
  is_demo: boolean;
  file_sha256: string;
  file_size: number;
  findings_in_file: number;
  counts: Record<string, number>;
  samples: Record<string, { key: string; title: string; severity: string }[]>;
  warnings: string[];
  limitations: string[];
  confirm_token: string;
  expires_at: string;
}

export interface FindingImport {
  id: string;
  ref: string;
  source_tool: string;
  source_format: string;
  format_version: string;
  source_run_id: string;
  source_generated_at: string;
  source_is_demo: boolean;
  file_sha256: string;
  file_size: number;
  counts: Record<string, number>;
  warnings: number;
  evidence_id: string | null;
  imported_by: string | null;
  imported_at: string;
}

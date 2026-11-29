/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  id: string;
  label: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { id: "overview", label: "Overview" },
  { id: "risks", label: "Risks", milestone: "M2" },
  { id: "assets", label: "Assets", milestone: "M2" },
  { id: "controls", label: "Controls", milestone: "M2" },
  { id: "assessments", label: "Assessments", milestone: "M5" },
  { id: "evidence", label: "Evidence", milestone: "M4" },
  { id: "remediation", label: "Remediation", milestone: "M6" },
  { id: "reports", label: "Reports", milestone: "M7" },
  { id: "settings", label: "Settings", milestone: "M1" },
];

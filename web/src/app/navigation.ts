/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  label: string;
  to?: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { label: "Overview", to: "/" },
  { label: "Risks", milestone: "M2" },
  { label: "Assets", milestone: "M2" },
  { label: "Controls", milestone: "M2" },
  { label: "Assessments", milestone: "M5" },
  { label: "Evidence", milestone: "M4" },
  { label: "Remediation", milestone: "M6" },
  { label: "Reports", milestone: "M7" },
  { label: "Settings", to: "/settings" },
];

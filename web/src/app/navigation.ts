/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  label: string;
  to?: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { label: "Overview", to: "/" },
  { label: "Risks", to: "/risks" },
  { label: "Assets", to: "/assets" },
  { label: "Controls", to: "/controls" },
  { label: "Assessments", to: "/assessments" },
  { label: "Evidence", to: "/evidence" },
  { label: "Remediation", to: "/remediation" },
  { label: "Reports", milestone: "M7" },
  { label: "Settings", to: "/settings" },
];

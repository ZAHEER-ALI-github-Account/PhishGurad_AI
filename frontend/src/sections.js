import {
  FileText,
  Fingerprint,
  Gauge,
  KeyRound,
  LayoutDashboard,
  MailWarning,
  Network,
  ScanSearch,
  Settings,
} from "lucide-react";

/**
 * The 9 sidebar sections. `label` must match the `section` field the API
 * returns for each lab (backend/app/labs/catalog.py). `phases` are the
 * BUILD.md phases that build the section's page.
 */
export const SECTIONS = [
  {
    path: "/",
    label: "Overview",
    icon: LayoutDashboard,
    description: "Security score, CIA Triad live check and recent activity.",
    phases: [9],
  },
  {
    path: "/scanner",
    label: "AI Threat Scanner",
    icon: ScanSearch,
    description: "Scan files for malware signs, and URLs and emails for phishing.",
    phases: [11, 12],
  },
  {
    path: "/email-url",
    label: "Email & URL Security",
    icon: MailWarning,
    description: "Machine-learning phishing detection with explainable reasons.",
    phases: [12],
  },
  {
    path: "/crypto",
    label: "Cryptography Center",
    icon: KeyRound,
    description: "Classical and modern ciphers: encrypt, decrypt and see every step.",
    phases: [7],
  },
  {
    path: "/network",
    label: "Network Security",
    icon: Network,
    description: "Host info, DNS lookup, safe port checks and a firewall simulator.",
    phases: [13],
  },
  {
    path: "/digital",
    label: "Digital Security",
    icon: Fingerprint,
    description: "Password security, threat library and steganography.",
    phases: [8, 10],
  },
  {
    path: "/risk",
    label: "Risk Assessment",
    icon: Gauge,
    description: "Likelihood × impact risk register, heat map and policy generator.",
    phases: [14],
  },
  {
    path: "/reports",
    label: "Security Reports",
    icon: FileText,
    description: "PDF reports of CIA status, crypto usage, scans and risks.",
    phases: [15],
  },
  {
    path: "/settings",
    label: "Settings",
    icon: Settings,
    description: "Default cipher, theme accent, activity history and model retraining.",
    phases: [15],
  },
];

/** Find the section a URL path belongs to ("/crypto/caesar" → Cryptography Center). */
export function findSection(pathname) {
  return SECTIONS.find(
    ({ path }) => pathname === path || (path !== "/" && pathname.startsWith(`${path}/`)),
  );
}

/** Format BUILD.md phase numbers: [9] → "Phase 9", [1,2,3,4] → "Phases 1–4", [3,5] → "Phases 3, 5". */
export function formatPhases(phases) {
  if (phases.length === 1) return `Phase ${phases[0]}`;
  const consecutive = phases.every((phase, i) => i === 0 || phase === phases[i - 1] + 1);
  return consecutive
    ? `Phases ${phases[0]}–${phases[phases.length - 1]}`
    : `Phases ${phases.join(", ")}`;
}

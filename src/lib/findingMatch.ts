import type { BundledToolEvidence, FindingMatchEvidence, FindingMatchKind } from "./types";

const DECLARED_NUGET_FINGERPRINT_PREFIX = "declared:nuget:";

export function declaredNugetFingerprint(packageName: string, advisoryId: string): string {
  return `${DECLARED_NUGET_FINGERPRINT_PREFIX}${packageName.toLowerCase()}|${advisoryId.toLowerCase()}`;
}

export function isDeclaredNugetFingerprint(fingerprint: string | undefined): boolean {
  return fingerprint?.startsWith(DECLARED_NUGET_FINGERPRINT_PREFIX) ?? false;
}

export const FINDING_MATCH_LABEL: Record<FindingMatchKind, string> = {
  package_version: "Package and version",
  go_symbol: "Go function symbols",
  upstream: "Package source or upstream dependency",
  go_module: "Go module version only",
  nested_workflow: "Workflow nested inside the scanned tree",
  local_installation: "Local installation only",
  cpe: "CPE product match",
  declared_range: "Declared version range (no lockfile)",
  unverified: "Match details unavailable",
};

export function findingMatchNeedsReview(evidence: FindingMatchEvidence | undefined): boolean {
  const kind = evidence?.kind;
  return Boolean(evidence?.bundledTool) || kind === "declared_range" || kind === "cpe" || kind === "go_module" || kind === "nested_workflow" || kind === "local_installation" || kind === "unverified";
}

export function findingMatchReviewLabel(evidence: FindingMatchEvidence | undefined): string | null {
  if (evidence?.kind === "declared_range") return "Declared";
  if (evidence?.kind === "go_module") return "Go version match";
  if (evidence?.bundledTool) return "Bundled tool";
  return findingMatchNeedsReview(evidence) ? "Check match" : null;
}

export function bundledToolLabel(tool: BundledToolEvidence): string {
  return tool.packageName ? `Bundled in ${tool.packageName}` : "Bundled in an installed npm tool";
}

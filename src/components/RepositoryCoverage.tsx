import { ArrowRight, CheckCircle, ShieldWarning, Warning } from "@phosphor-icons/react";

import { RepositoryNugetProjects } from "./RepositoryNugetProjects";
import { RepositoryBuildGraphImport, RepositoryBuildTargets } from "./RepositoryBuildTargets";
import { AppIcon } from "@/components/ui/app-icon";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/feedback";
import { hasCompleteScanCoverage, summarizeCoverageWarnings } from "@/lib/repositoryWorkspace";
import type { RepoOverview, RepoScanRun } from "@/lib/types";

function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return count === 1 ? singular : pluralForm;
}

export function RepositoryCoverage({
  detail,
  lastSuccessfulScan,
  onOpenDeclaredReview,
  onRefreshOverview,
}: {
  detail: RepoOverview;
  lastSuccessfulScan: RepoScanRun | null;
  onOpenDeclaredReview: () => void;
  onRefreshOverview: () => void;
}) {
  const graphImport = <RepositoryBuildGraphImport key={detail.summary.id} repoId={detail.summary.id} savedRevision={detail.buildGraphRevision} onChange={onRefreshOverview} />;
  if (!lastSuccessfulScan) {
    return (
      <div className="rounded-lg border border-hairline bg-surface-1">
        <EmptyState
          icon={ShieldWarning}
          title="No completed scan yet"
          description="Run a repository scan to inspect package coverage and project manifests."
        />
        {graphImport}
      </div>
    );
  }

  const coverage = summarizeCoverageWarnings(
    lastSuccessfulScan.coverageWarnings,
    detail.summary.sourceType,
  );
  const coverageComplete = hasCompleteScanCoverage(lastSuccessfulScan);
  const advisories = detail.nugetAdvisories ?? null;
  const declaredAdvisoryCount = advisories?.reviewableAdvisoryCount ?? 0;

  return (
    <div className="grid gap-4">
      <section
        aria-label="Scan coverage"
        className="rounded-lg border border-hairline bg-surface-1"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-3">
          <div className="flex items-center gap-2">
            <AppIcon
              className={`size-4 shrink-0 ${coverageComplete ? "text-status-success" : "text-[color:var(--badge-warning-fg)]"}`}
              icon={coverageComplete ? CheckCircle : Warning}
            />
            <h3 className="text-sm font-semibold text-ink">Scan coverage</h3>
          </div>
          <Badge variant={coverageComplete ? "success" : "warning"}>
            {coverageComplete ? "Complete" : "Coverage incomplete"}
          </Badge>
        </div>

        {lastSuccessfulScan.packageCount != null ? (
          <p className="border-b border-hairline px-4 py-2.5 text-xs text-ink-subtle">
            <span className="font-medium text-ink">{lastSuccessfulScan.packageCount.toLocaleString()}</span>{" "}
            {plural(lastSuccessfulScan.packageCount, "package")} cataloged in this scan
          </p>
        ) : null}

        {lastSuccessfulScan.evidenceComplete !== true ? (
          <p className="px-4 py-4 text-sm text-ink-subtle">
            The stored scan evidence is incomplete. Run a new scan to verify dependency scopes.
          </p>
        ) : lastSuccessfulScan.projectCoverageComplete === undefined ? (
          <p className="px-4 py-4 text-sm text-ink-subtle">Run a new scan to verify the dependency scopes for this repository.</p>
        ) : null}

        {coverage.groups.length > 0 ? (
          <div className="divide-y divide-hairline">
            {coverage.groups.map((group) => (
              <div key={group.kind} className="px-4 py-3">
                <p className="text-sm font-medium text-ink">{group.title}</p>
                {group.detail ? (
                  <p className="mt-1 text-xs text-ink-subtle">{group.detail}</p>
                ) : null}
                <ul className="mt-2.5 space-y-1">
                  {group.items.map((item) => (
                    <li
                      key={item}
                      className="rounded-md border border-hairline bg-surface-2 px-2.5 py-1.5 text-xs text-ink [overflow-wrap:anywhere]"
                    >
                      {group.kind === "other" ? item : <code>{item}</code>}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        ) : coverageComplete ? (
          <p className="px-4 py-4 text-sm text-ink-subtle">
            The latest scan verified the dependency scopes listed below.
          </p>
        ) : null}
        {graphImport}
      </section>

      {lastSuccessfulScan.projectCoverageComplete !== undefined ? (
        <RepositoryBuildTargets key={`${detail.summary.id}:${lastSuccessfulScan.id}`} repoId={detail.summary.id} scanRunId={lastSuccessfulScan.id} />
      ) : null}

      {advisories ? (
        <section
          aria-label="Declaration advisory checks"
          className="rounded-lg border border-hairline bg-surface-1"
        >
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-hairline px-4 py-3">
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-ink">Declaration advisory checks</h3>
              <p className="mt-1 text-xs text-ink-subtle">
                Compares direct manifest declarations against local advisories. Transitive dependencies require a lockfile or restore.
              </p>
            </div>
            {declaredAdvisoryCount > 0 || (advisories.truncated && advisories.possibleAdvisoryCount > 0) ? (
              <Button className="shrink-0" size="sm" variant="ghost" onClick={onOpenDeclaredReview}>
                {declaredAdvisoryCount > 0 ? `Open ${declaredAdvisoryCount} in Review` : "Open in Review"} <AppIcon className="size-4" icon={ArrowRight} />
              </Button>
            ) : null}
          </div>

          {!advisories.advisoryCheckAvailable ? (
            <p className="px-4 py-3 text-xs text-ink-subtle">
              {advisories.advisoryCheckError ?? "Local advisory data was unavailable during this scan."}
            </p>
          ) : (
            <div className="grid gap-2 p-4 sm:grid-cols-3">
              <div className="rounded-md border border-hairline bg-surface-2 px-3 py-2.5">
                <p className="text-xs text-ink-subtle">.NET projects resolved</p>
                <p className="mt-1 text-base font-semibold text-ink">
                  {advisories.resolvedProjects} of {advisories.totalProjects}
                </p>
                <p className="mt-0.5 text-xs text-ink-subtle">
                  {advisories.declarationOnlyProjects} with incomplete resolution
                </p>
              </div>
              <div className="rounded-md border border-hairline bg-surface-2 px-3 py-2.5">
                <p className="text-xs text-ink-subtle">Direct declarations checked</p>
                <p className="mt-1 text-base font-semibold text-ink">
                  {advisories.checkedDeclarations}
                </p>
                <p className="mt-0.5 text-xs text-ink-subtle">
                  {advisories.unevaluatedDeclarations > 0
                    ? `${advisories.unevaluatedDeclarations} could not be evaluated`
                    : "Checked against local advisory DB"}
                </p>
              </div>
              <div className="rounded-md border border-hairline bg-surface-2 px-3 py-2.5">
                <p className="text-xs text-ink-subtle">Possible advisory matches</p>
                <p className="mt-1 text-base font-semibold text-ink">
                  {advisories.possibleAdvisoryCount}
                </p>
                <p className="mt-0.5 text-xs text-ink-subtle">
                  {advisories.possibleDeclarationCount} matching{" "}
                  {plural(advisories.possibleDeclarationCount, "declaration")}
                </p>
              </div>
            </div>
          )}
          {advisories.truncated ? (
            <p className="border-t border-hairline px-4 py-3 text-xs text-ink-subtle">
              The NuGet report reached its size limit. Totals may include projects or advisories omitted from this view.
            </p>
          ) : null}
        </section>
      ) : null}

      {(detail.nugetProjectCount ?? 0) > 0 ? (
        <RepositoryNugetProjects
          key={`${detail.summary.id}:${lastSuccessfulScan.id}`}
          repoId={detail.summary.id}
          scanRunId={lastSuccessfulScan.id}
        />
      ) : null}
    </div>
  );
}

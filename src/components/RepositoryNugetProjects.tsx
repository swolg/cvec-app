import { CaretRight } from "@phosphor-icons/react";
import { useEffect, useState } from "react";

import { AppIcon } from "@/components/ui/app-icon";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/feedback";
import { listRepositoryNugetProjects } from "@/lib/api";
import type { NugetAdvisorySummary, NugetDeclaration, NugetProject } from "@/lib/types";

function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return count === 1 ? singular : pluralForm;
}

function declarationStatusBadge(declaration: NugetDeclaration): {
  label: string;
  variant: "warning" | "outline";
} | null {
  switch (declaration.evaluationStatus) {
    case "possible_match":
      return { label: "Possible match", variant: "warning" };
    case "unevaluated":
      return { label: "Could not evaluate", variant: "outline" };
    case "no_advisory_match":
      return { label: "No advisory match", variant: "outline" };
    default:
      return null;
  }
}

export function nugetDeclarationSummaryText(report: NugetAdvisorySummary): string {
  if (!report.advisoryCheckAvailable) {
    return report.advisoryCheckError ?? "Local advisory data was unavailable during this scan.";
  }
  const parts = [
    `${report.resolvedProjects} of ${report.totalProjects} .NET ${plural(report.totalProjects, "project")} resolved`,
  ];
  if (report.declarationOnlyProjects > 0) {
    parts.push(`${report.declarationOnlyProjects} with incomplete resolution`);
  }
  if (report.checkedDeclarations > 0) {
    parts.push(
      `${report.checkedDeclarations} direct ${plural(report.checkedDeclarations, "declaration")} checked locally`,
    );
  }
  if (report.unevaluatedDeclarations > 0) {
    parts.push(`${report.unevaluatedDeclarations} could not be evaluated`);
  }
  return parts.join(" · ");
}

export function RepositoryNugetProjects({ repoId, scanRunId }: { repoId: number; scanRunId: number }) {
  const [projects, setProjects] = useState<NugetProject[]>([]);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let current = true;
    setStatus("loading");
    listRepositoryNugetProjects(repoId, scanRunId).then(
      (projects) => {
        if (!current) return;
        setProjects(projects);
        setStatus("ready");
      },
      () => { if (current) setStatus("error"); },
    );
    return () => { current = false; };
  }, [repoId, scanRunId, attempt]);

  if (status === "loading") return <Spinner label="Loading .NET projects" />;
  if (status === "error") return (
    <div className="flex flex-wrap items-center gap-2 rounded-md border border-hairline bg-surface-1 p-3">
      <p role="alert" className="text-xs text-ink-muted">Could not load .NET project evidence for this scan.</p>
      <Button size="sm" variant="secondary" onClick={() => setAttempt((value) => value + 1)}>Retry</Button>
    </div>
  );

  return (
    <section aria-label=".NET projects" className="min-w-0 rounded-lg border border-hairline bg-surface-1">
      <header className="flex flex-wrap items-start justify-between gap-2 border-b border-hairline px-4 py-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-ink">.NET projects</h3>
            <Badge variant="outline">{projects.length}</Badge>
          </div>
          <p className="mt-1 text-xs text-ink-subtle">NuGet version requirements declared in the scanned project files.</p>
        </div>
      </header>
      <div className="divide-y divide-hairline">
        {projects.map((project) => (
          <details key={project.path} className="group" open={projects.length === 1}>
            <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-sm font-medium text-ink transition-colors hover:bg-row-hover-surface [&::-webkit-details-marker]:hidden">
              <span className="flex min-w-0 items-center gap-2">
                <AppIcon
                  className="size-3.5 shrink-0 text-ink-subtle transition-transform group-open:rotate-90"
                  icon={CaretRight}
                />
                <code className="min-w-0 text-xs font-medium text-ink [overflow-wrap:anywhere]">{project.path}</code>
              </span>
              <span className="flex shrink-0 items-center gap-2">
                <span className="hidden text-xs font-normal text-ink-subtle sm:inline">
                  {project.declarations.length} {plural(project.declarations.length, "declaration")}
                </span>
                <Badge variant={project.resolutionPath ? "outline" : "warning"}>
                  {project.resolutionPath ? "Resolved inventory" : "Resolution incomplete"}
                </Badge>
              </span>
            </summary>
            <div className="space-y-2 px-4 pb-3 pl-9 text-xs text-ink-subtle">
              {project.frameworks.length ? <p>{project.frameworks.join(" · ")}</p> : null}
              {project.resolutionPath ? (
                <p className="[overflow-wrap:anywhere]">
                  Resolved from <code>{project.resolutionPath}</code>
                </p>
              ) : null}
              {project.declarations.length ? (
                <ul
                  aria-label="Declared NuGet packages"
                  className="max-h-72 divide-y divide-hairline overflow-y-auto rounded-md border border-hairline"
                >
                  {project.declarations.map((item) => {
                    const statusBadge = declarationStatusBadge(item);
                    return (
                      <li
                        key={`${item.name}:${item.requirement ?? ""}:${item.requirementPath ?? ""}:${item.conditional}:${item.targetFramework ?? ""}`}
                        className="grid gap-1 px-3 py-2 [overflow-wrap:anywhere] sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]"
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium text-ink">{item.name}</span>
                          {item.targetFramework ? <Badge variant="outline">{item.targetFramework}</Badge> : null}
                          {item.conditional ? (
                            <span className="font-normal text-ink-subtle">Conditional</span>
                          ) : null}
                          {statusBadge ? (
                            <Badge variant={statusBadge.variant}>{statusBadge.label}</Badge>
                          ) : null}
                        </div>
                        <div className="space-y-0.5">
                          {item.requirement ? (
                            <code>{item.requirement}</code>
                          ) : (
                            <span>Version determined during restore</span>
                          )}
                          {item.requirementPath && item.requirementPath !== project.path ? (
                            <p>{item.requirementPath}</p>
                          ) : null}
                          {item.resolvedVersion ? (
                            <p>
                              Resolved <code>{item.resolvedVersion}</code>
                            </p>
                          ) : null}
                          {item.unevaluatedReason ? <p>{item.unevaluatedReason}</p> : null}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <p>0 literal package declarations</p>
              )}
            </div>
          </details>
        ))}
      </div>
    </section>
  );
}

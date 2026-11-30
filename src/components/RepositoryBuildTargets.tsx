import { useEffect, useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/feedback";
import { getRepositoryProjectCoverage, importRepositoryBuildGraph, removeRepositoryBuildGraph } from "@/lib/api";
import type { DependencyCoverageReport, DependencyCoverageStatus } from "@/lib/types";

const statusLabels: Record<DependencyCoverageStatus, string> = {
  verified: "Verified",
  missing: "Resolution missing",
  conflicting: "Conflicting evidence",
  unverified: "Unverified",
  target_list_unknown: "Target list unknown",
};

export function RepositoryBuildGraphImport({ repoId, savedRevision, onChange }: { repoId: number; savedRevision?: string; onChange: () => void }) {
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function update(action: "import" | "remove") {
    setBusy(true);
    setError(null);
    setStatus(null);
    try {
      if (action === "import") {
        const revision = await importRepositoryBuildGraph(repoId);
        if (revision === null) return;
        setStatus("Build evidence saved. Run a new scan to apply it.");
      } else {
        await removeRepositoryBuildGraph(repoId);
        setStatus("Imported evidence removed. Run a new scan to refresh coverage.");
      }
      onChange();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-2 border-t border-hairline px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" disabled={busy} onClick={() => void update("import")}>Import build graph</Button>
        {savedRevision ? (
          <>
            <Button variant="ghost" size="sm" disabled={busy} onClick={() => void update("remove")}>Remove import</Button>
            <p className="text-xs text-ink-subtle">Evidence for commit <code>{savedRevision.slice(0, 12)}</code></p>
          </>
        ) : null}
      </div>
      {status ? <p role="status" className="text-xs text-ink-subtle">{status}</p> : null}
      {error ? <p role="alert" className="text-xs text-ink">{error}</p> : null}
    </div>
  );
}

export function RepositoryBuildTargets({ repoId, scanRunId }: { repoId: number; scanRunId: number }) {
  const [report, setReport] = useState<DependencyCoverageReport | null>(null);
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let current = true;
    setState("loading");
    getRepositoryProjectCoverage(repoId, scanRunId).then((value) => {
      if (!current) return;
      setReport(value);
      setState("ready");
    }, () => {
      if (current) setState("error");
    });
    return () => { current = false; };
  }, [repoId, scanRunId, attempt]);

  if (state === "loading") return <Spinner label="Loading dependency scopes" />;
  if (state === "error") return (
    <div className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-1 p-4">
      <p role="alert" className="text-xs text-ink-subtle">Could not load project coverage.</p>
      <Button size="sm" variant="secondary" onClick={() => setAttempt((value) => value + 1)}>Retry</Button>
    </div>
  );
  if (!report) return null;

  const scopeCount = report.projectsWithUnknownTargets > 0
    ? `${report.verifiedTargets} ${report.verifiedTargets === 1 ? "scope" : "scopes"} verified`
    : `${report.verifiedTargets} of ${report.totalTargets} scopes verified`;

  return (
    <section aria-label="Dependency scopes" className="min-w-0 rounded-lg border border-hairline bg-surface-1">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-4 py-3">
        <h3 className="text-sm font-semibold text-ink">Dependency scopes</h3>
        <p className="text-xs text-ink-subtle">{scopeCount}</p>
      </div>
      {report.targets.length === 0 ? (
        <p className="px-4 py-3 text-sm text-ink-subtle">No dependency projects were detected.</p>
      ) : (
        <div className="divide-y divide-hairline">
          {report.targets.map((target) => (
            <details key={JSON.stringify([target.projectPath, target.ecosystem, target.status === "target_list_unknown" ? null : target.target])} className="px-4 py-3">
              <summary className="cursor-pointer text-sm text-ink [overflow-wrap:anywhere]">
                <code>{target.projectPath}</code>
                <span className="mx-2 text-xs text-ink-subtle">{target.ecosystem} · {target.target}</span>
                <Badge variant={target.status === "verified" ? "success" : "warning"}>{statusLabels[target.status]}</Badge>
              </summary>
              <div className="mt-2 grid gap-2 text-xs text-ink-subtle [overflow-wrap:anywhere]">
                {target.reason ? <p>{target.reason}</p> : null}
                {target.sourcePath ? <p>Evidence <code>{target.sourcePath}</code></p> : null}
                {target.status === "verified" ? <p>{target.packageCount} resolved packages</p> : null}
                {target.packages.length > 0 ? (
                  <ul className="max-h-56 overflow-y-auto rounded-md border border-hairline bg-surface-2 px-3 py-2">
                    {target.packages.map((pkg) => (
                      <li key={JSON.stringify([pkg.name, pkg.version])}><code>{pkg.name}@{pkg.version}</code></li>
                    ))}
                  </ul>
                ) : null}
              </div>
            </details>
          ))}
        </div>
      )}
      {report.truncated ? <p className="border-t border-hairline px-4 py-3 text-xs text-ink-subtle">Some dependency scopes or package details are omitted from this view.</p> : null}
    </section>
  );
}

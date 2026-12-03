# Getting started

Follow the [macOS build instructions](../README.md#build-and-run-on-macos) to build and run CVEC locally.

## First run

1. **Choose a repository folder:** Open **Repositories → Choose folder** (or **Settings → General → Local repositories**) and select a local Git repository or parent folder (defaults to `~/code`).
2. **Run a scan:** Make sure `syft` and `grype` are installed, then choose **Scan all**. The first run downloads the Grype vulnerability database and can take a moment.
3. **Review findings:** Open **Review** to inspect affected packages, remediation evidence, and mark findings as reviewed or snoozed. Closing the window keeps CVEC running in the menubar.
4. **Public advisories (optional):** Open **Intelligence**, pick watched topics, and choose **Fetch advisories** to compare public advisories against packages found in your local scans.
5. **Private GitHub repos (optional):** Follow the [GitHub connection guide](github-connection.md) to connect your own GitHub App, or clone repositories locally under your watched folder.
6. **AI chat and Fix workspaces (optional):** Configure Codex, Grok, or OpenCode in [AI connections](ai-connections.md). Try [Fix workspaces](fix-workspaces.md) on a clean, disposable Git repository first and review diffs and rescan results before applying changes.

## Scan builds and SBOMs

Select a repository and open **Artifacts → Choose and scan**. Select a built file, build folder, macOS app bundle, Docker or OCI image archive, OCI layout, or pre-generated Syft, CycloneDX or SPDX SBOM. Use the artifact produced by the same CI build you deploy. CVEC saves the input fingerprint, package count and Grype findings in the artifact history. Container results cover the platform selected by Syft and the image's final filesystem. SBOM results depend on the package evidence in the supplied file.

CVEC scans a temporary local copy of the selected input. Build files and folders support up to 8 GiB, and SBOM files support up to 128 MiB. Artifact scans have their own history alongside repository source scans.

## Known limitations

- **macOS first:** Targets macOS 12+; native testing has focused on Apple Silicon.
- **Updating:** Quit CVEC from the menubar, [back up your app data](local-data.md#back-up-your-app-data), pull the latest `main`, and rebuild.
- **Scanner coverage** shows the total number of cataloged packages and the verified dependency scopes in **Coverage**. Missing or conflicting resolution data leaves the affected scopes incomplete while other projects can still be scanned. Earlier findings remain open until a scan covers the projects and targets where they were observed. The Dependencies tab lists packages observed in the current scan. SwiftPM and CocoaPods projects require build evidence to verify their targets. Use build evidence for profiles or platforms that depend on package-manager evaluation.
- **Bun coverage** uses text-based `bun.lock` files to verify registry packages and declared workspaces in the normal repository scan. Runtime and development scopes use the package versions selected for each workspace. For platform-dependent packages, local scans report the local target. GitHub scans require build evidence to verify a platform-dependent target when the platform is unknown. Local archives without a pinned package version and patches can require additional build evidence.
- **npm** checks root overrides, including nested rules that the lockfile can verify. Each reachable dependency needs a lockfile entry, including optional dependencies. An optional peer can be absent. Override rules that CVEC cannot verify from the lockfile need a resolved build graph.
- **uv** checks workspace membership, the Python versions supported by all members, constraints, overrides and exclusions. For a direct HTTP(S) source in `tool.uv.sources`, the declared source, locked requirement and selected package must agree. Conditional sources, conditional overrides and dependencies or extras supplied by a build backend require build evidence.
- **Cargo** checks Git references and workspace-root crates.io patches against the consuming lockfile. A local patch's manifest also has to agree with its locked dependencies. Explicit feature selection and source overrides in Cargo configuration require a resolved build graph.
- **NuGet coverage** shows coverage gaps, declaration checks and .NET project manifests in the repository **Coverage** tab. For projects without a verified restore inventory, CVEC checks literal direct requirements against the local Grype database, including central versions and simple target framework conditions. Custom MSBuild imports and dynamic metadata may require a restore. **Review → Possible (Declared)** and the **Overview** findings switcher show possible matches with per-project evidence in the Finding Inspector. Confirmed findings and transitive NuGet dependencies require resolved versions from lockfiles, legacy `packages.config`, restore metadata (`dotnet restore` generates `obj/project.assets.json` locally), or scanned builds.
- **Match evidence** in Review includes the package version, matching method, and location when available. Go binary scans use function symbols when the scanner can read them. Review flags CPE matches, declared version ranges without lockfile resolution, embedded workflows, JavaScript versions found only in a local installation, and matches based solely on Go module versions for verification before choosing a fix.
- **Transitive Cargo exceptions:** A small set of Linux-only or unmaintained transitive Cargo notices have documented exceptions; see [dependency assurance](dependency-assurance.md).
- **AI runtimes:** Analysis (read-only) and Fix workspaces have different requirements; see [runtime compatibility](fix-workspaces.md#runtime-compatibility). Live Grok Fix behavior is currently unverified beyond automated adapter tests.

## Importing a resolved build graph

Open **Coverage → Import build graph** and select a JSON export of the dependency graph from a trusted build. CVEC uses the import on the exact Git revision with the listed input files unchanged. On a local checkout, commit the source inputs before producing the graph and scan a clean checkout of that revision. CVEC evaluates the graph locally using its Grype advisory database.

Use `version` 1, the full Git commit in `revision`, and repository-relative paths mapped to lowercase SHA-256 digests in `inputs`. Include each project file and the lockfiles and build configuration used by the resolver. Give every target the exact project, ecosystem and profile it represents. Reuse the target label from **Coverage** when supplying evidence for a listed target. For a dynamic project such as Gradle, provide one target for each resolved configuration you want to scan. Use the package-manager graph including its transitive edges, with versioned package URLs and unique package IDs within each target. `roots` contain the direct package IDs for that target.

For each dynamic project, `expectedTargets` can specify the full list of targets from the build configuration or CI matrix. CVEC verifies each supplied graph and reports expected targets with missing evidence. If the expected list is unavailable, CVEC shows the verified targets and leaves the project's coverage incomplete.

```json
{
  "version": 1,
  "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "inputs": {
    "build.gradle.kts": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  },
  "expectedTargets": [
    {
      "project": "build.gradle.kts",
      "ecosystem": "Gradle",
      "targets": ["runtimeClasspath", "testRuntimeClasspath"]
    }
  ],
  "targets": [
    {
      "project": "build.gradle.kts",
      "ecosystem": "Gradle",
      "target": "runtimeClasspath",
      "roots": ["example"],
      "packages": [
        {
          "id": "example",
          "purl": "pkg:maven/example.fixture/example@1.0.0",
          "dependencies": []
        }
      ]
    }
  ]
}
```

This example verifies `runtimeClasspath` and reports `testRuntimeClasspath` as missing. Replace the illustrative revision, digest, and package graph with values from your build. A finding observed in an imported target requires a current graph for that target while the project exists. Importing a new graph replaces the saved import for that repository. Scan again to apply it or select **Remove import** to resume scanning with repository inputs alone. For a released binary or container, scan the build artifact or its associated SBOM under **Artifacts**.

## Feedback

Report reproducible bugs via the repository's issue form with your commit SHA, macOS/tool versions, and reproduction steps. Redact private repo names, source code, and credentials before attaching logs or screenshots.

For suspected security vulnerabilities, use the [private security reporting channel](../SECURITY.md).

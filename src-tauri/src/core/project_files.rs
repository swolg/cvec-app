// Project types whose build targets require explicit resolution evidence.
pub(crate) struct ProjectFiles {
    pub ecosystem: &'static str,
    pub target: &'static str,
    pub manifests: &'static [&'static str],
    pub locks: &'static [&'static str],
}

impl ProjectFiles {
    pub(crate) fn for_name(name: &str) -> Option<&'static Self> {
        const fn project(
            ecosystem: &'static str,
            target: &'static str,
            manifests: &'static [&'static str],
            locks: &'static [&'static str],
        ) -> ProjectFiles {
            ProjectFiles {
                ecosystem,
                target,
                manifests,
                locks,
            }
        }
        const PROJECTS: &[ProjectFiles] = &[
            project(
                "SwiftPM",
                "Package graph",
                &["Package.swift"],
                &["Package.resolved"],
            ),
            project("CocoaPods", "Pod targets", &["Podfile"], &["Podfile.lock"]),
            project(
                "Dart",
                "Pub dependency graph",
                &["pubspec.yaml"],
                &["pubspec.lock"],
            ),
            project("Go", "Module graph", &["go.mod"], &["go.sum"]),
            project(
                "Composer",
                "Installed dependencies",
                &["composer.json"],
                &["composer.lock"],
            ),
            project(
                "Bundler",
                "Gem groups and platforms",
                &["Gemfile", "gems.rb"],
                &["Gemfile.lock", "gems.locked"],
            ),
            project("Mix", "Build environments", &["mix.exs"], &["mix.lock"]),
            project(
                "Deno",
                "Module graph",
                &["deno.json", "deno.jsonc"],
                &["deno.lock"],
            ),
            project(
                "Gradle",
                "Build configurations",
                &["build.gradle", "build.gradle.kts"],
                &["gradle.lockfile"],
            ),
            project("Maven", "Build profiles", &["pom.xml"], &[]),
            project(
                "Python",
                "Build environment",
                &["Pipfile"],
                &["Pipfile.lock"],
            ),
            project(
                "Python",
                "Build environment",
                &["setup.py", "setup.cfg"],
                &[],
            ),
        ];
        PROJECTS.iter().find(|project| {
            project
                .manifests
                .iter()
                .chain(project.locks)
                .any(|file| file.eq_ignore_ascii_case(name))
        })
    }
}

// A filename alone cannot establish a project. The coverage fallback also
// requires a package observation from Syft at this exact path.
pub(crate) fn lockfile_name(name: &str) -> bool {
    [
        ".lock",
        ".lock.hcl",
        ".lock.json",
        ".lock.toml",
        ".lock.yaml",
        ".lock.yml",
        "-lock.json",
        "-lock.yaml",
        "-lock.yml",
        ".lockfile",
    ]
    .iter()
    .any(|ending| name.ends_with(ending))
}

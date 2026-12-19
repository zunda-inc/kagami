# kagami

[![crates.io](https://img.shields.io/crates/v/kagami-cli.svg)](https://crates.io/crates/kagami-cli)
[![CI](https://github.com/zunda-inc/kagami/actions/workflows/ci.yml/badge.svg)](https://github.com/zunda-inc/kagami/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

**kagami** checks a YAML list of software and versions for publicly disclosed security vulnerabilities.

Dependency scanners like `npm audit` or Dependabot only inspect packages declared in a lockfile. **kagami** covers the software those tools cannot see—such as a PHP runtime installed on a server, Docker Engine running on a host, or a Kubernetes controller pinned by image tag in a manifest. List the software and versions you run in `kagami.yaml`, and kagami checks each target against either the [GitHub Advisory Database](https://github.com/advisories) or the security advisories published directly in a project's GitHub repository.

## Installation

Install `kagami` from [crates.io](https://crates.io/crates/kagami-cli) using [Cargo](https://www.rust-lang.org/tools/install) (requires Rust 1.91 or later):

```sh
cargo install --locked kagami-cli
```

> [!TIP]
> The crate on crates.io is named `kagami-cli` because `kagami` is taken by an unrelated project. The installed command is `kagami`.

## Quick Start

1. Create a `kagami.yaml` file in your directory and list the software you run:

```yaml
targets:
  # Check a package in the GitHub Advisory Database
  - name: k8s.io/ingress-nginx
    version: 1.11.4
    ecosystem: go
    advisory_type: github

  # Check security advisories published in a GitHub repository
  - version: 8.5.9
    advisory_type: github_repository
    repository_path: php/php-src
```

2. Run `kagami` in the same directory (see [GitHub Authentication](#github-authentication) to avoid API rate limits):

```console
$ kagami
25 Advisories found for 2 targets - Critical 3, High 7, Medium 12, Low 3, Unknown 0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📦 k8s.io/ingress-nginx@1.11.4 Github go
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
9 Advisories found - Critical 1, High 5, Medium 2, Low 1, Unknown 0
Critical - ingress-nginx admission controller RCE escalation
ID         GHSA-mgvx-rpfc-9mpv / CVE-2025-1974
URL        https://github.com/advisories/GHSA-mgvx-rpfc-9mpv
CVSS v3    9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
CVSS v4    N/A
EPSS       99.384% (99.9th percentile)
Published  2025-03-25 (updated 2026-02-04)
Affected   go/k8s.io/ingress-nginx < 1.11.5 (patched: 1.11.5)
           go/k8s.io/ingress-nginx >= 1.12.0-beta.0, < 1.12.1 (patched: 1.12.1)

...
```

See this repository's [`kagami.yaml`](kagami.yaml) for a larger working example.

## Command-Line Options

```text
kagami [OPTIONS] [CONFIG_FILE_PATH]
```

| Argument / Option | Default | Description |
|---|---|---|
| `CONFIG_FILE_PATH` | `kagami.yaml` or `kagami.yml` | Path to the config file. When omitted, kagami looks for `kagami.yaml` first, then `kagami.yml`, in the current directory. |
| `-o`, `--output-format <FORMAT>` | `text` | Output format: `text`, `json`, `yaml`, or `simple-markdown-text`. |
| `-l`, `--log-level <LEVEL>` | `warn` | Log verbosity: `error`, `warn`, `info`, `debug`, or `trace`. |
| `-f`, `--fail-on-severity <SEVERITY>` | Not set | Exit with status `1` if an advisory of this severity or higher is found: `unknown`, `low`, `medium`, `high`, or `critical` (see [Exit Codes and CI Usage](#exit-codes-and-ci-usage)). |
| `-V`, `--version` | — | Print version information (add `--fancy` for an ASCII logo). |
| `-h`, `--help` | — | Print help information. |

Command-line options override the corresponding settings in the config file. Logs are written to `stderr`, so they never mix with the report output on `stdout`.

## Configuration

### Global Settings

Top-level fields in `kagami.yaml` configure default behavior across the run:

| Field | Default | Allowed Values |
|---|---|---|
| `targets` | `[]` | List of software targets to check (see [Target Fields](#target-fields)). |
| `output_format` | `text` | `text`, `json`, `yaml`, `simple_markdown_text` (note: uses underscores in YAML, hyphens on the CLI). |
| `log_level` | `warn` | `error`, `warn`, `info`, `debug`, `trace` |
| `fail_on_severity` | Not set | `unknown`, `low`, `medium`, `high`, `critical` |

### Target Fields

Each entry under `targets` describes one piece of software to check:

| Field | Required | Description |
|---|---|---|
| `advisory_type` | Yes | Advisory source: `github` or `github_repository` (see [Advisory Sources](#advisory-sources-github-vs-github_repository)). |
| `version` | Yes | Installed version as a full semantic version (e.g., `1.29.0` or `1.33.0-rc.1`). Partial versions (`1.29`) and `v`-prefixed versions (`v1.29.0`) are rejected. |
| `name` | For `github` | Package name in the GitHub Advisory Database (e.g., `k8s.io/kubernetes`). Optional for `github_repository`, where it only sets the display name in the output. |
| `ecosystem` | No | Restricts a `github` lookup to a specific ecosystem (e.g., `go`, `npm`, `pip`). |
| `repository_path` | For `github_repository` | GitHub repository publishing the advisories, written as `owner/repo` (e.g., `php/php-src`). |
| `ignore` | No | List of GHSA or CVE IDs to ignore for this target (see [`ignore`](#ignore)). |
| `packages` | No | Only evaluate advisory entries matching these package names (see [`packages`](#packages)). |
| `release_branch` | No | Only evaluate version ranges within the target's release branch: `major`, `minor`, or `patch` (see [`release_branch`](#release_branch)). |
| `ignore_before_published_at` | No | Skip patched advisories published before this RFC 3339 timestamp (see [`ignore_before_published_at`](#ignore_before_published_at)). |

### Advisory Sources: `github` vs `github_repository`

- **`github` (GitHub Advisory Database)** — Queries the global [GitHub Advisory Database](https://github.com/advisories) by package `name` (and optional `ecosystem`). Because GitHub reviews these advisories and standardizes their version ranges, **prefer `github` whenever your software is listed there**. Many standalone tools and infrastructure components—not just libraries—are indexed in the database as Go modules, including:
  - Kubernetes (`k8s.io/kubernetes`)
  - ingress-nginx (`k8s.io/ingress-nginx`)
  - Docker Engine (`github.com/moby/moby`)
  - Argo CD (`github.com/argoproj/argo-cd/v2`)
- **`github_repository` (Repository Security Advisories)** — Reads the advisories published directly under the **Security > Advisories** tab of a project's GitHub repository (`repository_path: owner/repo`). Use this when:
  - The software is not listed as a package in the global database, such as PHP (`php/php-src`) or Envoy Gateway (`envoyproxy/gateway`).
  - You want to detect newly published advisories before GitHub reviews and imports them into the global database.

> [!NOTE]
> Some Go projects use Git release tags that do not follow Go module versioning rules—for example, Dex (`github.com/dexidp/dex`) tags `v2.x.y` releases without a `/v2` module suffix. For those projects, the GitHub Advisory Database records vulnerable ranges using Go pseudo-versions (such as `0.0.0-20260303131938-204dbb2e3ff7`), which will not match normal release versions like `2.41.0`. Use `github_repository` (`dexidp/dex`) for those projects instead.

### Filtering Results and Avoiding False Positives

Repository advisories vary widely in how maintainers list packages and version ranges. The options below help suppress triaged advisories and eliminate false positives.

#### `ignore`

Excludes specific advisories that you have already reviewed and confirmed do not affect your environment. Ignored advisories are omitted from the output and do not trigger `fail_on_severity`. You can specify either GHSA IDs or CVE IDs:

```yaml
targets:
  - name: k8s.io/ingress-nginx
    version: 1.11.4
    ecosystem: go
    advisory_type: github
    ignore:
      - GHSA-4789-qfc9-5f9q
      - CVE-2025-49844
```

#### `packages`

**When to use:** Some repositories bundle multiple sub-packages, platforms, or components into a single advisory—sometimes with completely different version schemes. For example, a `dotnet/runtime` advisory may list Windows-only packages (`Microsoft.NETCore.App.Runtime.win-x64`) or IIS components (`aspnetcorev2_inprocess.dll`, versioned as `15.0.x` / `16.0.x`) alongside the Linux runtime (`10.0.x`).

**How it works:** When `packages` is set, kagami only checks vulnerability entries whose package name matches one of your listed names:

- Matching is case-insensitive.
- Write exact package names in `kagami.yaml` (wildcards are not expanded in config). If an advisory entry itself uses a `.*` wildcard (such as `Microsoft.AspNetCore.App.Runtime.*`), kagami matches it against any listed package under that prefix (such as `Microsoft.AspNetCore.App.Runtime.linux-x64`).
- Advisory entries that omit a package name altogether are always checked.

```yaml
targets:
  - name: .NET Runtime
    version: 10.0.14
    advisory_type: github_repository
    repository_path: dotnet/runtime
    packages:
      - Microsoft.NETCore.App.Runtime.linux-x64
```

#### `release_branch`

**When to use:** Some projects maintain multiple active release branches and write each branch's vulnerable range without a lower bound. For example, a PHP (`php/php-src`) advisory might list `< 8.3.36` and `< 8.4.27` as separate entries. Without branch filtering, a patched `8.3.36` release still satisfies `< 8.4.27` and is falsely flagged as vulnerable.

**How it works:** Setting `release_branch` tells kagami to ignore version ranges that belong to other release branches. Choose how your target project defines its branches:

- `minor`: Matches `MAJOR.MINOR` (for `8.3.36`, only ranges within `8.3.x` are evaluated).
- `major`: Matches `MAJOR` (for `8.3.36`, only ranges within `8.x` are evaluated).
- `patch`: Matches `MAJOR.MINOR.PATCH` (only ranges pinned to `8.3.36` are evaluated).

Multi-branch ranges in a single entry (such as `< 1.8.4, < 1.9.1`) are split into per-branch ranges first and then checked individually (see [How Version Ranges Are Parsed](#how-version-ranges-are-parsed)). Versionless ranges such as `All` always apply regardless of `release_branch`.

```yaml
targets:
  - name: PHP
    version: 8.3.36
    advisory_type: github_repository
    repository_path: php/php-src
    release_branch: minor
```

> [!IMPORTANT]
> - **Do not use `release_branch` on end-of-life (EOL) branches** (for example, PHP 8.1). New advisories no longer include entries for unmaintained branches, so filtering to an EOL branch will hide real vulnerabilities.
> - **Ranges that cross branch boundaries are skipped.** Under `release_branch: minor`, a broad range like `>= 3.0.0, <= 3.6.22` spans `3.0` through `3.6` and will not match `3.6.22`. Likewise, when an advisory lists only LTS branches (e.g., `< 3.20.6, < 3.27.3`), kagami expands the second range to `>= 3.21.0, < 3.27.3` to cover the unpatched `3.21`–`3.26` branches; because that expanded range starts at `3.21`, it spans multiple minor versions and is also skipped under `minor`.

#### `ignore_before_published_at`

**When to use:** Projects like Envoy and Redis often write a single broad vulnerable range (such as `<= 1.39.0` or `All`) across all branches and record per-branch fixes only in the advisory's "Patched versions" field. Because kagami matches against the vulnerable version range rather than the patched-versions field, a patched release on an older branch can still fall inside that broad range.

**How it works:** Set `ignore_before_published_at` to the release timestamp of the exact version you run. kagami skips advisories published before that timestamp—since a release cut after the advisory was published already contains its fix. Advisories that have no patched version yet (such as empty or `TBD`) are still reported even if published earlier.

```yaml
targets:
  - name: envoy
    version: 1.39.1
    advisory_type: github_repository
    repository_path: envoyproxy/envoy
    ignore_before_published_at: 2026-08-27T01:18:49Z
```

> [!IMPORTANT]
> - Must be a full timestamp including time and time zone (RFC 3339, e.g., `2026-08-27T01:18:49Z`). A date alone (`2026-08-27`) is rejected.
> - Update this timestamp whenever you upgrade `version`, and **never** set it later than your version's actual release time, or advisories published after your release will be hidden too.

## Output and CI Usage

### Output Formats

| CLI (`-o`) / YAML (`output_format`) | Description |
|---|---|
| `text` | Colored human-readable report for the terminal (default). |
| `json` | Full scan results as JSON, suitable for scripts and automation. |
| `yaml` | Full scan results as YAML. |
| `simple-markdown-text` / `simple_markdown_text` | Compact Markdown summary with one line per advisory (severity emoji + link), ideal for posting to Slack, GitHub Issues, or Microsoft Teams. |

### Exit Codes and CI Usage

By default, `kagami` exits with:

- `0` when the check completes—**even if vulnerabilities were found**.
- `1` only when an execution error occurs (such as an invalid config file or a failed GitHub API request).

To fail a CI pipeline when vulnerabilities are detected, pass `-f` / `--fail-on-severity` (or set `fail_on_severity` in `kagami.yaml`). `kagami` will print the full report as usual and then exit with `1` if any reported advisory meets or exceeds that severity:

```sh
# Fail CI on High or Critical vulnerabilities
kagami -f high

# Fail CI on any vulnerability (Unknown is the lowest severity)
kagami -f unknown
```

Severity levels from lowest to highest: `unknown` < `low` < `medium` < `high` < `critical`.

## GitHub Authentication

`kagami` queries advisories via the GitHub REST API and looks for an API token in the following order:

1. `GH_TOKEN` environment variable
2. `GITHUB_TOKEN` environment variable
3. `gh auth token` (if authenticated with the [GitHub CLI](https://cli.github.com/))

If no token is found, `kagami` falls back to unauthenticated requests, which GitHub rate-limits to **60 requests per hour**.

> [!NOTE]
> `kagami` only reads public advisory endpoints, so your token does not need any scopes or permissions.

## How Version Ranges Are Parsed

`kagami` determines whether a target is affected by matching its `version` against each advisory's vulnerable version ranges:

- **GitHub Advisory Database (`github`)**: Advisories already use clean, GitHub-normalized version ranges.
- **Repository Advisories (`github_repository`)**: Maintainers write version ranges by hand in free-form formats—such as `>= v1.19.0`, `All`, `1.2.0 through 1.8.7`, or `1.20.1 and earlier`. `kagami` normalizes recognizable patterns into standard SemVer requirements:
  - **Unrecognized ranges**: If a range still cannot be parsed after normalization (for example, `NONE` or a commit hash note), `kagami` logs a warning to `stderr` and treats that entry as non-matching instead of aborting the run. Check warned advisories manually.
  - **Multiple upper bounds (`< 1.8.4, < 1.9.1`)**: Interpreted as one fix per release branch (`< 1.8.4 || >= 1.9.0, < 1.9.1`) rather than a literal `AND`. Branches older than the lowest bound (e.g., `1.7.x`) and unmentioned intermediate minor versions within the same major version (which never received a fix) remain treated as affected.
  - **Bare versions (`10.0.0`)**: Treated as an exact version match (`= 10.0.0`), unlike Cargo SemVer where `10.0.0` means `^10.0.0`. However, if a bare version sits directly next to an open-ended bound for the same range, it supplies the missing bound (for example, `>= 5.0.0, 6.0.0` becomes `>= 5.0.0, <= 6.0.0`, and `1.55.0, < 1.55.23` becomes `>= 1.55.0, < 1.55.23`).
  - **Lists of versions (`1.37.0, 1.36.4`)**: Treated as exact matches (`= 1.37.0 || = 1.36.4`). Note that some maintainers write a list of versions to mean "these versions and all earlier releases in each branch"—if your release branch appears in such a list, check the advisory description.
  - **Hyphen ranges (`3.2.0 - 3.3.8` or `1.9.0-1.9.6`)**: Converted to inclusive bounds (`>= ... , <= ...`). When written without spaces, a hyphen is only treated as a range if followed by a dotted numeric version (`1.9.6`), so pre-release tags (`10.0.0-rc.1`) and patch levels (`7.1.1-4`) remain intact as single versions.
  - **Pre-release target versions (`1.32.0-rc.2`)**: Checked both as the pre-release itself and as its corresponding final release (`1.32.0`), because strict SemVer rules exclude pre-releases from general ranges like `< 1.32.10` or `*`. *(Note: With `advisory_type: github`, GitHub filters advisories server-side using the exact version string first, so a pre-release target may return fewer advisories than its final release.)*

Because hand-written repository advisories do not always express every release branch accurately, always review the `Affected` ranges printed in `kagami`'s output before taking action.

## Development

The Rust toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml) and can be installed with `rustup toolchain install`. CI runs the following checks on every pull request:

```sh
cargo nextest run
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

If you do not have [cargo-nextest](https://nexte.st/) installed, `cargo test` works as well.

## Security

See [SECURITY.md](SECURITY.md) for instructions on reporting a security vulnerability in `kagami`.

## License

`kagami` is released under the [MIT License](LICENSE.md).

Copyright (c) 2026 ZUNDA Inc.

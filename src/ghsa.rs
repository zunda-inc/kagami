use crate::advisory::{
    Advisory, CvssScore, CvssSeverities, Epss, Package, Severity, TargetWithAdvisory, Vulnerability,
};
use crate::error::KagamiError;
use crate::ghsa_workaround::{PatchedSecurityAdvisoriesHandler, PatchedSecurityAdvisory};
use crate::normalize_version::normalize_version_range;
use crate::{AdvisoryType, Target};
use itertools::Itertools;
use log::{debug, info, trace, warn};
use octocrab::Octocrab;
use octocrab::models::security_advisories as gh;
use regex::Regex;
use semver::{Op, Prerelease, Version, VersionReq};
use std::error::Error;

pub async fn find_vulnerabilities(
    targets: &Vec<Target>,
    octocrab: &Octocrab,
) -> Result<Vec<TargetWithAdvisory>, Box<dyn Error>> {
    let mut results: Vec<TargetWithAdvisory> = vec![];

    for target in targets {
        match target.advisory_type {
            AdvisoryType::Github => {
                let target_version = &target.version;
                let target_name = match &target.name {
                    Some(s) => format!("{s}@{target_version}"),
                    None => {
                        return Err(Box::new(KagamiError::OptionalGuard(
                            "target.name".to_string(),
                        )));
                    }
                };

                info!(
                    "Checking `{}` in the GitHub advisory database (ecosystem: {}).",
                    target_name,
                    target.ecosystem.as_deref().unwrap_or("any")
                );

                let security_advisories_query = PatchedSecurityAdvisoriesHandler::new(octocrab);
                let mut query = security_advisories_query
                    .list()
                    .affects(target_name.clone());
                if let Some(ecosystem) = &target.ecosystem {
                    query = query.ecosystem(ecosystem)
                };
                query = query.per_page(100);

                let page_result = query.send().await?;
                let all_result = octocrab.all_pages(page_result).await?;
                debug!(
                    "Fetched {} advisories for `{}`.",
                    all_result.len(),
                    target_name
                );

                let mapped_results = process_advisory_type_github(target, &all_result)?;
                debug!(
                    "{} of them affect `{}`.",
                    mapped_results.advisories.len(),
                    target_name
                );

                results.push(mapped_results);
            }
            AdvisoryType::GithubRepository => {
                let repository_path = match target.extract_repository_path()? {
                    Some(s) => s,
                    None => {
                        return Err(Box::new(KagamiError::OptionalGuard(
                            "repository_path".to_string(),
                        )));
                    }
                };

                info!(
                    "Checking the advisories published in `{}/{}` for version `{}`.",
                    repository_path[0], repository_path[1], target.version
                );

                let repo_adv_page = octocrab
                    .repos(repository_path[0], repository_path[1])
                    .security_advisories()
                    .list()
                    .state("published")
                    .per_page(100)
                    .send()
                    .await?;
                let all_result = octocrab.all_pages(repo_adv_page).await?;
                debug!(
                    "Fetched {} published advisories from `{}/{}`.",
                    all_result.len(),
                    repository_path[0],
                    repository_path[1]
                );

                let mapped_results = process_advisory_type_github_repository(target, &all_result)?;
                debug!(
                    "{} of them affect version `{}`.",
                    mapped_results.advisories.len(),
                    target.version
                );

                results.push(mapped_results);
            }
        }
    }

    Ok(results)
}

fn process_advisory_type_github(
    target: &Target,
    results: &Vec<PatchedSecurityAdvisory>,
) -> Result<TargetWithAdvisory, Box<dyn Error>> {
    let mut mapped_advisories: Vec<Advisory> = vec![];
    let target_ignore_list = match &target.ignore {
        Some(s) => s,
        None => &vec![],
    };

    for advisory in results {
        if let Some(cve_id) = &advisory.cve_id
            && target_ignore_list.contains(cve_id)
        {
            trace!("`{}` is in the ignore list.", cve_id);
            continue;
        }

        if target_ignore_list.contains(&advisory.ghsa_id) {
            trace!("`{}` is in the ignore list.", advisory.ghsa_id);
            continue;
        }

        let vulnerabilities = match &advisory.vulnerabilities {
            Some(v) => v,
            None => {
                trace!(
                    "`{}` has no vulnerability entries, skipped.",
                    advisory.ghsa_id
                );
                continue;
            }
        };

        if Some(advisory.published_at) < target.ignore_before_published_at
            && has_any_patched_version(&target.packages, vulnerabilities)
        {
            trace!("`{:?}` is before the ignore date.", advisory.published_at);
            continue;
        }

        if !is_target_version_for_vulnerabilities(
            &advisory.ghsa_id,
            &target.version,
            &target.packages,
            vulnerabilities,
        ) {
            trace!(
                "`{}` does not affect version `{}`, skipped.",
                advisory.ghsa_id, target.version
            );
            continue;
        }

        trace!(
            "`{}` affects version `{}`.",
            advisory.ghsa_id, target.version
        );
        mapped_advisories.push(map_advisory(advisory));
    }

    Ok(TargetWithAdvisory {
        name: target.name.clone(),
        version: target.version.clone(),
        ecosystem: target.ecosystem.clone(),
        advisory_type: target.advisory_type,
        repository_path: target.repository_path.clone(),
        advisories: mapped_advisories
            .iter()
            .sorted_by_key(|a| a.severity.order())
            .cloned()
            .collect(),
    })
}

fn process_advisory_type_github_repository(
    target: &Target,
    results: &Vec<gh::RepositoryAdvisory>,
) -> Result<TargetWithAdvisory, Box<dyn Error>> {
    let mut mapped_advisories: Vec<Advisory> = vec![];
    let target_ignore_list = match &target.ignore {
        Some(s) => s,
        None => &vec![],
    };

    for advisory in results {
        if let Some(cve_id) = &advisory.cve_id
            && target_ignore_list.contains(cve_id)
        {
            trace!("`{}` is in the ignore list.", cve_id);
            continue;
        }

        if target_ignore_list.contains(&advisory.ghsa_id) {
            trace!("`{}` is in the ignore list.", advisory.ghsa_id);
            continue;
        }

        let vulnerabilities = match &advisory.vulnerabilities {
            Some(v) => v,
            None => {
                trace!(
                    "`{}` has no vulnerability entries, skipped.",
                    advisory.ghsa_id
                );
                continue;
            }
        };

        if Some(advisory.published_at) < Some(target.ignore_before_published_at)
            && has_any_patched_version(&target.packages, vulnerabilities)
        {
            trace!("`{:?}` is before the ignore date.", advisory.published_at);
            continue;
        }

        if !is_target_version_for_vulnerabilities(
            &advisory.ghsa_id,
            &target.version,
            &target.packages,
            vulnerabilities,
        ) {
            trace!(
                "`{}` does not affect version `{}`, skipped.",
                advisory.ghsa_id, target.version
            );
            continue;
        }

        trace!(
            "`{}` affects version `{}`.",
            advisory.ghsa_id, target.version
        );
        mapped_advisories.push(map_repository_advisory(advisory)?);
    }

    Ok(TargetWithAdvisory {
        name: target.name.clone(),
        version: target.version.clone(),
        ecosystem: target.ecosystem.clone(),
        advisory_type: target.advisory_type,
        repository_path: target.repository_path.clone(),
        advisories: mapped_advisories
            .iter()
            .sorted_by_key(|a| a.severity.order())
            .cloned()
            .collect(),
    })
}

pub fn has_any_patched_version(
    target_packages: &Option<Vec<String>>,
    vulnerabilities: &[octocrab::models::security_advisories::Vulnerability],
) -> bool {
    let number_regex = Regex::new("[0-9]").expect("Regex parse failure");
    let vulnerabilities = vulnerabilities
        .iter()
        .filter(|v| is_target_package(target_packages, v))
        .collect::<Vec<_>>();

    vulnerabilities.iter().any(|v| {
        match v
            .patched_versions
            .as_ref()
            .or(v.first_patched_version.as_ref())
        {
            Some(p) => number_regex.is_match(p),
            None => false,
        }
    })
}

pub fn is_target_package(
    target_packages: &Option<Vec<String>>,
    vulnerability: &octocrab::models::security_advisories::Vulnerability,
) -> bool {
    let target_packages = target_packages.as_ref();

    if let Some(target_packages) = target_packages {
        let target_packages = target_packages
            .iter()
            .map(|p| p.to_lowercase())
            .collect::<Vec<_>>();
        let is_target_package = vulnerability
            .package
            .as_ref()
            .and_then(|p| p.name.as_ref())
            .map(|n| {
                if n.contains(".*") {
                    let asterisk_name = n.to_lowercase().replace(".*", ".");
                    return target_packages
                        .iter()
                        .any(|p| p.starts_with(&asterisk_name));
                }

                target_packages.contains(&n.to_lowercase())
            });

        // It's not in target package
        if is_target_package == Some(false) {
            trace!(
                "`{:?}` is not target package.",
                vulnerability.package.as_ref().and_then(|p| p.name.as_ref())
            );
            return false;
        }
    }

    true
}

// The name that tells the packages of an advisory apart, in lowercase because names compare
// ignoring case. The entries without a name belong together, whatever their ecosystem says.
//   `Microsoft.NETCore.App.Runtime.linux-x64`  ->  Some(`microsoft.netcore.app.runtime.linux-x64`)
//   no package, no name or an empty name       ->  None
fn package_name(vulnerability: &gh::Vulnerability) -> Option<String> {
    vulnerability
        .package
        .as_ref()
        .and_then(|p| p.name.as_ref())
        .filter(|name| !name.is_empty())
        .map(|name| name.to_lowercase())
}

pub fn is_target_version_for_vulnerabilities(
    advisory_id: impl Into<String>,
    target_version: impl Into<String>,
    target_packages: &Option<Vec<String>>,
    vulnerabilities: &[octocrab::models::security_advisories::Vulnerability],
) -> bool {
    let advisory_id: String = advisory_id.into();
    let target_version: String = target_version.into();

    vulnerabilities.iter().any(|v| {
        if !is_target_package(target_packages, v) {
            return false;
        }

        let vulnerable_version_range = match &v.vulnerable_version_range {
            Some(r) => r,
            None => return false,
        };

        // The entries of one package are read together: php-src writes the fix of each release
        // branch as an entry of its own, like `< 8.4.27` and `< 8.5.12`.
        let package_ranges = vulnerabilities
            .iter()
            .filter(|other| package_name(other) == package_name(v))
            .filter_map(|other| other.vulnerable_version_range.as_deref())
            .collect::<Vec<_>>();

        match version_is_in_range_of_package(
            &target_version,
            vulnerable_version_range,
            &package_ranges,
        ) {
            Ok(is_in_range) => is_in_range,
            Err(e) => {
                // Repository advisories are written by hand, so a range is not always valid semver.
                // Keep going instead of failing the whole run, but ask the user to check it.
                warn!(
                    "Could not parse the version range `{}` of `{}` ({}). It is treated as not affecting version `{}`, please check the advisory manually.",
                    vulnerable_version_range, advisory_id, e, target_version
                );
                false
            }
        }
    })
}

fn map_advisory(advisory: &PatchedSecurityAdvisory) -> Advisory {
    Advisory {
        ghsa_id: advisory.ghsa_id.clone(),
        cve_id: advisory.cve_id.clone(),
        summary: advisory.summary.clone(),
        description: advisory.description.clone().unwrap_or_default(),
        severity: map_severity(&advisory.severity),
        cvss_severities: map_cvss_severities(advisory.cvss_severities.as_ref()),
        epss: advisory
            .epss
            .as_ref()
            .and_then(|e| e.percentage.zip(e.percentile))
            .map(|(percentage, percentile)| Epss {
                percentage,
                percentile,
            }),
        html_url: advisory.html_url.to_string(),
        published_at: advisory.published_at,
        updated_at: advisory.updated_at,
        withdrawn_at: advisory.withdrawn_at,
        vulnerabilities: advisory
            .vulnerabilities
            .iter()
            .flatten()
            .map(map_vulnerability)
            .collect(),
    }
}

fn map_repository_advisory(advisory: &gh::RepositoryAdvisory) -> Result<Advisory, KagamiError> {
    let published_at = advisory
        .published_at
        .ok_or_else(|| KagamiError::OptionalGuard("advisory.published_at".to_string()))?;
    let updated_at = advisory
        .updated_at
        .ok_or_else(|| KagamiError::OptionalGuard("advisory.updated_at".to_string()))?;

    Ok(Advisory {
        ghsa_id: advisory.ghsa_id.clone(),
        cve_id: advisory.cve_id.clone(),
        summary: advisory.summary.clone(),
        description: advisory.description.clone().unwrap_or_default(),
        severity: map_severity(advisory.severity.as_deref().unwrap_or_default()),
        cvss_severities: map_cvss_severities(advisory.cvss_severities.as_ref()),
        // Repository advisories don't carry EPSS.
        epss: None,
        html_url: advisory.html_url.to_string(),
        published_at,
        updated_at,
        withdrawn_at: advisory.withdrawn_at,
        vulnerabilities: advisory
            .vulnerabilities
            .iter()
            .flatten()
            .map(map_vulnerability)
            .collect(),
    })
}

fn map_severity(severity: &str) -> Severity {
    match severity {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Unknown,
    }
}

fn map_cvss_severities(cvss: Option<&gh::CvssSeverities>) -> CvssSeverities {
    let map_score = |score: Option<&gh::CvssScore>| CvssScore {
        vector_string: score.and_then(|s| s.vector_string.clone()),
        score: score.and_then(|s| s.score),
    };

    CvssSeverities {
        cvss_v3: map_score(cvss.and_then(|c| c.cvss_v3.as_ref())),
        cvss_v4: map_score(cvss.and_then(|c| c.cvss_v4.as_ref())),
    }
}

fn map_vulnerability(vulnerability: &gh::Vulnerability) -> Vulnerability {
    let package = vulnerability.package.as_ref();

    Vulnerability {
        package: Package {
            ecosystem: package.map(|p| p.ecosystem.clone()).unwrap_or_default(),
            name: package.and_then(|p| p.name.clone()).unwrap_or_default(),
        },
        vulnerable_version_range: vulnerability
            .vulnerable_version_range
            .clone()
            .unwrap_or_default(),
        // Global advisories only fill `first_patched_version`, so fall back to it.
        patched_versions: match &vulnerability.patched_versions {
            Some(s) => s.split(',').map(|s| s.trim().to_string()).collect(),
            None => vulnerability
                .first_patched_version
                .iter()
                .cloned()
                .collect(),
        },
    }
}

pub fn version_is_in_target_range(
    version: impl Into<String>,
    target_range: impl Into<String>,
) -> Result<bool, Box<dyn Error>> {
    version_is_in_range_of_package(version, target_range, &[])
}

// Like `version_is_in_target_range`, but reads the range next to the ranges that the advisory
// gives for the same package. An upper bound without a lower bound names the fix of its release
// branch, so it does not reach down into a branch that has an upper bound of its own. A branch
// without one never got the fix, so it stays inside.
//   (8.4.28, `< 8.5.12`, [`< 8.4.27`, `< 8.5.12`])            ->  false  (8.4 is fixed in 8.4.27)
//   (8.4.26, `< 8.4.27`, [`< 8.4.27`, `< 8.5.12`])            ->  true
//   (8.1.20, `< 8.2.35`, [`< 8.2.35`, `< 8.3.36`])            ->  true   (8.1 has no fix)
//   (8.1.5, `< 8.2.18`, [`> 8.1.11, < 8.1.28`, `< 8.2.18`])   ->  false  (8.1 has its own range)
//   (8.4.28, `>= 8.0.0, < 8.5.12`, [`< 8.4.27`, `>= 8.0.0, < 8.5.12`])  ->  true  (a lower bound)
fn version_is_in_range_of_package(
    version: impl Into<String>,
    target_range: impl Into<String>,
    package_ranges: &[&str],
) -> Result<bool, Box<dyn Error>> {
    let version: String = version.into();
    let parsed_version = match Version::parse(&version) {
        Ok(v) => v,
        Err(e) => return Err(Box::new(e)),
    };

    // `VersionReq` lets a pre-release like `1.32.0-rc.2` match only a range that names a
    // pre-release of 1.32.0, so it would never be in `< 1.32.10` or `*`. A pre-release is
    // therefore also checked as the release it leads to.
    let mut release_version = parsed_version.clone();
    release_version.pre = Prerelease::EMPTY;

    let target_range = target_range.into();
    trace!("Original target range: {:?}", target_range);
    let normalized_target_range = normalize_version_range(&target_range);
    trace!("Normalizing version range: {:?}", normalized_target_range);
    let target_ranges = normalized_target_range.split("||").map(|s| s.trim());

    for range in target_ranges {
        let req = match VersionReq::parse(range) {
            Ok(v) => v,
            Err(e) => return Err(Box::new(e)),
        };

        if req.matches(&parsed_version) || req.matches(&release_version) {
            let is_fix_of_another_branch = is_upper_bound_only(&req)
                && !has_upper_bound_in_branch(&req, &parsed_version)
                && branch_has_upper_bound(&parsed_version, package_ranges);
            if is_fix_of_another_branch {
                trace!(
                    "Version `{}` is below `{}`, but its release branch has an upper bound of its own.",
                    version, range
                );
                continue;
            }

            trace!("Version `{}` matches the range `{}`.", version, range);
            return Ok(true);
        }
    }

    trace!(
        "Version `{}` does not match the range `{}`.",
        version, target_range
    );
    Ok(false)
}

// Whether the requirement is made of upper bounds only.
//   `< 8.5.12`            ->  true
//   `>= 8.5.0, < 8.5.12`  ->  false
//   `*`                   ->  false
fn is_upper_bound_only(requirement: &VersionReq) -> bool {
    let comparators = &requirement.comparators;
    !comparators.is_empty()
        && comparators
            .iter()
            .all(|c| matches!(c.op, Op::Less | Op::LessEq))
}

// Whether the requirement has an upper bound in the release branch of the version, which is its
// major and minor number.
//   (`< 8.4.27`, 8.4.28)           ->  true
//   (`> 8.1.11, < 8.1.28`, 8.1.5)  ->  true
//   (`< 8.5.12`, 8.4.28)           ->  false
//   (`>= 8.4.0`, 8.4.28)           ->  false
fn has_upper_bound_in_branch(requirement: &VersionReq, version: &Version) -> bool {
    requirement.comparators.iter().any(|c| {
        matches!(c.op, Op::Less | Op::LessEq)
            && c.major == version.major
            && c.minor == Some(version.minor)
    })
}

// Whether one of the ranges has an upper bound in the release branch of the version. A range that
// cannot be read names no branch.
//   (8.4.28, [`< 8.4.27`, `< 8.5.12`])  ->  true
//   (8.1.20, [`< 8.2.35`, `< 8.3.36`])  ->  false
fn branch_has_upper_bound(version: &Version, ranges: &[&str]) -> bool {
    ranges.iter().any(|range| {
        normalize_version_range(*range)
            .split("||")
            .filter_map(|alternative| VersionReq::parse(alternative.trim()).ok())
            .any(|requirement| has_upper_bound_in_branch(&requirement, version))
    })
}

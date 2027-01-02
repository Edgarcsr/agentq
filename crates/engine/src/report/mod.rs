//! Renders assessments as text, JSON, Markdown, SARIF or a CycloneDX CBOM.

mod cbom;
mod json;
mod markdown;
mod sarif;
mod text;

use crate::analysis::is_analyzed;
use crate::assess::{Assessment, Recommendation, Replacements, Urgency};
use crate::detect::Language;
use crate::finding::{Finding, NistStatus};
use crate::i18n::Lang;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Markdown,
    /// SARIF 2.1.0, for code scanning in CI.
    Sarif,
    /// CycloneDX 1.6 cryptographic bill of materials.
    Cbom,
}

/// Everything a report is built from.
pub struct Report<'a> {
    /// The directory that was analyzed, as given by the user.
    pub root: String,
    pub files: &'a [(PathBuf, Language)],
    /// Dependency manifests and lockfiles that were read.
    pub manifests: &'a [PathBuf],
    pub assessments: Vec<Assessment>,
    /// Uses whose algorithm is not in the knowledge base, sorted by location.
    pub unassessed: &'a [Finding],
    /// Files that should have been analyzed but could not be read as text.
    pub unreadable: &'a [PathBuf],
    pub knowledge_version: String,
    /// Language of the labels and of the advice.
    pub lang: Lang,
}

/// Counts shown at the top of every format.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Summary {
    pub files: usize,
    pub findings: usize,
    /// Uses of algorithms that are not in the knowledge base.
    pub unassessed: usize,
    /// Files that could not be read as text.
    pub unreadable: usize,
    pub by_nist_status: BTreeMap<String, usize>,
    pub by_urgency: BTreeMap<String, usize>,
    pub by_algorithm: BTreeMap<String, usize>,
    /// Share of detected files per language, in percent.
    pub languages: BTreeMap<String, LanguageShare>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LanguageShare {
    pub files: usize,
    pub percent: f64,
    /// Whether the files were analyzed, or only listed.
    pub analyzed: bool,
}

impl Summary {
    /// The languages whose files were only listed, most files first, each as
    /// "Rust (3)".
    fn not_analyzed(&self) -> Vec<String> {
        let mut listed: Vec<_> = self
            .languages
            .iter()
            .filter(|(_, share)| !share.analyzed)
            .collect();
        // Stable, so languages with as many files stay in alphabetical order.
        listed.sort_by_key(|(_, share)| std::cmp::Reverse(share.files));
        listed
            .iter()
            .map(|(label, share)| format!("{label} ({})", share.files))
            .collect()
    }
}

impl Report<'_> {
    pub fn summary(&self) -> Summary {
        let mut summary = Summary {
            files: self.files.len(),
            findings: self.assessments.len(),
            unassessed: self.unassessed.len(),
            unreadable: self.unreadable.len(),
            by_nist_status: BTreeMap::new(),
            by_urgency: BTreeMap::new(),
            by_algorithm: BTreeMap::new(),
            languages: BTreeMap::new(),
        };
        for assessment in &self.assessments {
            *summary
                .by_nist_status
                .entry(nist_status_name(assessment.nist_status).into())
                .or_default() += 1;
            *summary
                .by_urgency
                .entry(urgency_name(assessment.urgency).into())
                .or_default() += 1;
            *summary
                .by_algorithm
                .entry(assessment.finding.algorithm.clone())
                .or_default() += 1;
        }
        for (_, language) in self.files {
            summary
                .languages
                .entry(language.label().into())
                .or_insert(LanguageShare {
                    files: 0,
                    percent: 0.0,
                    analyzed: is_analyzed(*language),
                })
                .files += 1;
        }
        for share in summary.languages.values_mut() {
            share.percent = share.files as f64 * 100.0 / self.files.len() as f64;
        }
        summary
    }

    /// Assessments ordered by urgency (highest first), then by location.
    pub fn sorted_assessments(&self) -> Vec<&Assessment> {
        let mut sorted: Vec<&Assessment> = self.assessments.iter().collect();
        sort_most_urgent_first(&mut sorted);
        sorted
    }
}

/// Orders assessments by urgency (highest first), then by file, line and column.
pub fn sort_most_urgent_first(assessments: &mut [&Assessment]) {
    assessments.sort_by(|a, b| {
        b.urgency.cmp(&a.urgency).then_with(|| {
            (&a.finding.file, a.finding.line, a.finding.column).cmp(&(
                &b.finding.file,
                b.finding.line,
                b.finding.column,
            ))
        })
    });
}

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Text => text::render(report),
        Format::Json => json::render(report),
        Format::Markdown => markdown::render(report),
        Format::Sarif => sarif::render(report),
        Format::Cbom => cbom::render(report),
    }
}

pub(crate) fn nist_status_name(status: NistStatus) -> &'static str {
    match status {
        NistStatus::Acceptable => "acceptable",
        NistStatus::Deprecated => "deprecated",
        NistStatus::LegacyUse => "legacy_use",
        NistStatus::Disallowed => "disallowed",
        NistStatus::NotApproved => "not_approved",
    }
}

pub(crate) fn urgency_name(urgency: Urgency) -> &'static str {
    match urgency {
        Urgency::High => "high",
        Urgency::Medium => "medium",
        Urgency::Low => "low",
        Urgency::None => "none",
    }
}

/// `2048-bit`, or an empty string when the size is not known.
pub(crate) fn key_size_label(bits: Option<u32>) -> String {
    bits.map_or(String::new(), |bits| format!("{bits}-bit"))
}

/// Names of the alternatives for one purpose, joined for display.
pub(crate) fn names(group: &Replacements, lang: Lang) -> String {
    let names: Vec<String> = group
        .options
        .iter()
        .map(|option| lang.alternative(option, group.purpose))
        .collect();
    names.join(", ")
}

/// Implementations of the recommended alternatives, without repeats.
pub(crate) fn implementations(recommendations: &[Recommendation]) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::new();
    for recommendation in recommendations {
        for implementation in &recommendation.implementations {
            if !seen.contains(&implementation.as_str()) {
                seen.push(implementation);
            }
        }
    }
    seen
}

/// A small project to test reports and interfaces with. Other crates reach it
/// through the `test-fixtures` feature, as a dev-dependency only.
#[cfg(any(test, feature = "test-fixtures"))]
#[doc(hidden)]
pub mod fixtures {
    use super::*;
    use crate::assess::assess_with;
    use crate::finding::{Confidence, Finding, Purpose};
    use crate::knowledge::KnowledgeBase;
    use crate::mosca::Mosca;

    pub fn files() -> Vec<(PathBuf, Language)> {
        vec![
            (PathBuf::from("src/a.js"), Language::JavaScriptTypeScript),
            (PathBuf::from("src/b.ts"), Language::JavaScriptTypeScript),
            (PathBuf::from("main.go"), Language::Go),
            (PathBuf::from("app.py"), Language::Python),
        ]
    }

    pub fn assessments() -> Vec<Assessment> {
        let finding = |file: &str, line, algorithm: &str, purpose: Purpose, key_size| Finding {
            file: PathBuf::from(file),
            line,
            column: 5,
            snippet: format!("use({algorithm}) | tricky"),
            library: "node:crypto".into(),
            algorithm: algorithm.into(),
            purpose,
            purpose_confidence: purpose.stated_confidence(),
            key_size,
            confidence: Confidence::High,
        };
        // Signatures that must stay trusted for ten years keep ECDSA high
        // whatever today's date, so the order of the fixture never changes.
        let mosca = Mosca {
            authenticity_years: 10,
            ..Mosca::default()
        };
        [
            finding("src/a.js", 10, "sha2-256", Purpose::Hash, None),
            finding("src/a.js", 3, "ecdsa", Purpose::Signature, Some(256)),
            finding("src/b.ts", 7, "ecdh", Purpose::KeyExchange, Some(256)),
        ]
        .iter()
        .filter_map(|finding| assess_with(finding, KnowledgeBase::embedded(), Lang::En, &mosca))
        .collect()
    }

    /// One RSA key whose purpose is `purpose`, as certain as `confidence`.
    pub fn rsa_key(purpose: Purpose, confidence: Option<Confidence>, lang: Lang) -> Assessment {
        let mut finding = assessments().remove(0).finding;
        finding.algorithm = "rsa".into();
        finding.purpose = purpose;
        finding.purpose_confidence = confidence;
        crate::assess::assess(&finding, KnowledgeBase::embedded(), lang)
            .expect("RSA is in the knowledge base")
    }

    /// [`assessments`], but the purpose of the ECDSA key was inferred.
    pub fn assessments_with_inferred_purpose() -> Vec<Assessment> {
        let mut assessments = assessments();
        let ecdsa = assessments
            .iter_mut()
            .find(|a| a.finding.algorithm == "ecdsa")
            .expect("the fixture has an ECDSA key");
        ecdsa.finding.purpose_confidence = Some(Confidence::Medium);
        assessments
    }

    pub fn report(files: &[(PathBuf, Language)]) -> Report<'_> {
        Report {
            root: "project".into(),
            files,
            manifests: &[],
            assessments: assessments(),
            knowledge_version: KnowledgeBase::embedded().version.clone(),
            lang: Lang::En,
            unassessed: &[],
            unreadable: &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_counts_nist_status_urgency_algorithm_and_language_share() {
        let files = fixtures::files();
        let summary = fixtures::report(&files).summary();
        assert_eq!(summary.files, 4);
        assert_eq!(summary.findings, 3);
        assert_eq!(summary.by_nist_status["acceptable"], 3);
        assert_eq!(summary.by_urgency["high"], 2);
        assert_eq!(summary.by_urgency["none"], 1);
        assert_eq!(summary.by_algorithm["ecdh"], 1);
        assert_eq!(summary.languages["JS/TS"].files, 2);
        assert_eq!(summary.languages["JS/TS"].percent, 50.0);
        assert_eq!(summary.languages["Go"].percent, 25.0);
        assert!(summary.languages["JS/TS"].analyzed);
        assert!(!summary.languages["Go"].analyzed);
    }

    #[test]
    fn findings_are_sorted_by_urgency_then_location() {
        let files = fixtures::files();
        let report = fixtures::report(&files);
        let order: Vec<_> = report
            .sorted_assessments()
            .iter()
            .map(|a| (a.finding.algorithm.as_str(), a.finding.line))
            .collect();
        assert_eq!(order, [("ecdsa", 3), ("ecdh", 7), ("sha2-256", 10)]);
    }

    #[test]
    fn every_format_says_what_was_not_analyzed() {
        const FORMATS: [Format; 5] = [
            Format::Text,
            Format::Json,
            Format::Markdown,
            Format::Sarif,
            Format::Cbom,
        ];
        let mut files = fixtures::files();
        files.push(("a.rs".into(), Language::Rust));
        files.push(("b.rs".into(), Language::Rust));
        let unreadable = [PathBuf::from("project/video.ts")];
        let mut report = fixtures::report(&files);
        report.unreadable = &unreadable;
        for format in FORMATS {
            let text = render(&report, format);
            assert!(text.contains("video.ts"), "{format:?}: {text}");
            assert!(text.contains("Rust"), "{format:?}: {text}");
            if format != Format::Json {
                // The language with most files comes first.
                assert!(text.find("Rust (2)") < text.find("Go (1)"), "{text}");
            }
        }
        let json = |format| -> serde_json::Value {
            serde_json::from_str(&render(&report, format)).unwrap()
        };
        assert_eq!(json(Format::Json)["summary"]["unreadable"], 1);
        let run = &json(Format::Sarif)["runs"][0];
        let notes = &run["invocations"][0]["toolExecutionNotifications"];
        assert_eq!(notes.as_array().unwrap().len(), 2);
        assert_eq!(
            notes[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "video.ts"
        );
        let cbom = json(Format::Cbom);
        assert_eq!(cbom["compositions"][0]["aggregate"], "incomplete");

        let analyzed = &files[..2];
        for format in FORMATS {
            let text = render(&fixtures::report(analyzed), format);
            for extra in [
                "not analyzed",
                "could not be read",
                "invocations",
                "compositions",
                "agentq:notAnalyzed",
            ] {
                assert!(!text.contains(extra), "{format:?} has `{extra}`: {text}");
            }
        }
    }
}

use crate::analyzer::Analyzer;
use crate::assess::{Assessment, assess_all_with};
use crate::detect::{Language, scan_manifests_with, scan_source_files_with};
use crate::finding::Finding;
use crate::i18n::Lang;
use crate::knowledge::KnowledgeBase;
use crate::modules::java::JavaAnalyzer;
use crate::modules::javascript::{JavaScriptAnalyzer, manifest};
use crate::modules::python::PythonAnalyzer;
use crate::mosca::Mosca;
use std::fs;
use std::path::{Path, PathBuf};

/// The analyzer for `language`, if one exists yet.
fn analyzer_for(language: Language) -> Option<&'static dyn Analyzer> {
    match language {
        Language::JavaScriptTypeScript => Some(&JavaScriptAnalyzer),
        Language::Python => Some(&PythonAnalyzer),
        Language::Java => Some(&JavaAnalyzer),
        _ => None,
    }
}

/// Whether files in `language` are analyzed. The others are only listed.
pub fn is_analyzed(language: Language) -> bool {
    analyzer_for(language).is_some()
}

/// Runs the analyzer of each file's language and returns all findings sorted
/// by file, line and column. Files that are not valid UTF-8 are skipped.
pub fn analyze_files(files: &[(PathBuf, Language)]) -> Vec<Finding> {
    let mut findings: Vec<Finding> = files
        .iter()
        .filter_map(|(path, language)| {
            let analyzer = analyzer_for(*language)?;
            let source = fs::read_to_string(path).ok()?;
            Some(analyzer.analyze(path, &source))
        })
        .flatten()
        .collect();
    findings.sort_by(|a, b| (&a.file, a.line, a.column).cmp(&(&b.file, b.line, b.column)));
    findings
}

/// Findings for the dependencies declared in `manifests`, sorted by location.
/// Unreadable files are skipped.
pub fn analyze_manifests(manifests: &[PathBuf]) -> Vec<Finding> {
    let mut findings: Vec<Finding> = manifests
        .iter()
        .filter_map(|path| {
            let source = fs::read_to_string(path).ok()?;
            Some(manifest::analyze(path, &source))
        })
        .flatten()
        .collect();
    findings.sort_by(|a, b| (&a.file, a.line, a.column).cmp(&(&b.file, b.line, b.column)));
    findings
}

/// Everything found in one directory, before any filtering.
pub struct Analysis {
    /// Source files in the recognized languages, sorted by path.
    pub files: Vec<(PathBuf, Language)>,
    /// Dependency manifests and lockfiles that were read, sorted by path.
    pub manifests: Vec<PathBuf>,
    /// Every finding, assessed against the embedded knowledge base.
    pub assessments: Vec<Assessment>,
    /// Calls to known cryptographic APIs that name an algorithm missing from
    /// the knowledge base. They cannot be assessed, but an inventory that
    /// hides them would look more complete than it is.
    pub unassessed: Vec<Finding>,
}

/// Scans `root`, analyzes the files it can and assesses the findings,
/// writing the advice in `lang`.
///
/// The urgency comes from the default [`Mosca`] years, whatever the user saved,
/// so an interface must call [`analyze_directory_using`] instead: the same use
/// must have the same urgency in all of them.
pub fn analyze_directory(root: &Path, lang: Lang) -> Analysis {
    analyze_directory_with(root, lang, false)
}

/// Like [`analyze_directory`], with the tests too when `include_tests` is set.
pub fn analyze_directory_with(root: &Path, lang: Lang, include_tests: bool) -> Analysis {
    analyze_directory_using(root, lang, include_tests, &Mosca::default())
}

/// Like [`analyze_directory_with`], with the urgency decided by `mosca`.
pub fn analyze_directory_using(
    root: &Path,
    lang: Lang,
    include_tests: bool,
    mosca: &Mosca,
) -> Analysis {
    let mut files = scan_source_files_with(root, include_tests);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifests = scan_manifests_with(root, include_tests);
    manifests.sort();
    let mut findings = analyze_files(&files);
    findings.extend(analyze_manifests(&manifests));
    findings.sort_by(|a, b| (&a.file, a.line, a.column).cmp(&(&b.file, b.line, b.column)));
    let knowledge = KnowledgeBase::embedded();
    let assessments = assess_all_with(&findings, knowledge, lang, mosca);
    let unassessed = findings
        .into_iter()
        .filter(|finding| knowledge.get(&finding.algorithm).is_none())
        .collect();
    Analysis {
        files,
        manifests,
        assessments,
        unassessed,
    }
}

#[cfg(test)]
mod language_tests {
    use super::*;

    #[test]
    fn javascript_typescript_python_and_java_are_analyzed_for_now() {
        let analyzed = Language::ALL.iter().filter(|l| is_analyzed(**l));
        assert_eq!(
            analyzed.collect::<Vec<_>>(),
            [
                &Language::Python,
                &Language::Java,
                &Language::JavaScriptTypeScript
            ]
        );
    }
}

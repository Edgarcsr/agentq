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
use crate::source;
use std::collections::HashMap;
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

/// How many files there are of each language, most files first.
pub fn language_counts(files: &[(PathBuf, Language)]) -> Vec<(Language, usize)> {
    let mut counts: HashMap<Language, usize> = HashMap::new();
    for (_, language) in files {
        *counts.entry(*language).or_default() += 1;
    }
    let mut ranked: Vec<(Language, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    ranked
}

/// Runs the analyzer of each file's language and returns all findings sorted
/// by file, line and column. Files that cannot be read as text are skipped.
pub fn analyze_files(files: &[(PathBuf, Language)]) -> Vec<Finding> {
    read_files(files).0
}

/// The findings of [`analyze_files`] and the files that could not be read.
fn read_files(files: &[(PathBuf, Language)]) -> (Vec<Finding>, Vec<PathBuf>) {
    let analyzed = files
        .iter()
        .filter_map(|(path, language)| Some((path, analyzer_for(*language)?)));
    let mut findings = Vec::new();
    let mut unreadable = Vec::new();
    for (path, analyzer) in analyzed {
        match source::read(path) {
            Some(text) => findings.extend(analyzer.analyze(path, &text)),
            None => unreadable.push(path.clone()),
        }
    }
    sort_by_location(&mut findings);
    (findings, unreadable)
}

/// Findings for the dependencies declared in `manifests`, and the manifests
/// that could not be read.
fn read_manifests(manifests: &[PathBuf]) -> (Vec<Finding>, Vec<PathBuf>) {
    let mut findings = Vec::new();
    let mut unreadable = Vec::new();
    for path in manifests {
        match source::read(path) {
            Some(text) => findings.extend(manifest::analyze(path, &text)),
            None => unreadable.push(path.clone()),
        }
    }
    (findings, unreadable)
}

fn sort_by_location(findings: &mut [Finding]) {
    findings.sort_by(|a, b| (&a.file, a.line, a.column).cmp(&(&b.file, b.line, b.column)));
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
    /// Files in an analyzed language, and manifests, that could not be read as
    /// text. Files in the other languages are not here: see [`is_analyzed`].
    pub unreadable: Vec<PathBuf>,
}

impl Analysis {
    /// How many source files could not be read.
    pub fn unreadable_sources(&self) -> usize {
        let unreadable = |(path, _): &&(PathBuf, Language)| self.unreadable.contains(path);
        self.files.iter().filter(unreadable).count()
    }

    /// Whether there are source files and not one of them was analyzed, so that
    /// finding nothing says nothing about the project.
    pub fn nothing_analyzed(&self) -> bool {
        !self.files.is_empty()
            && self
                .files
                .iter()
                .all(|(path, language)| !is_analyzed(*language) || self.unreadable.contains(path))
    }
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
    let (mut findings, mut unreadable) = read_files(&files);
    let (declared, unreadable_manifests) = read_manifests(&manifests);
    manifests.retain(|path| !unreadable_manifests.contains(path));
    findings.extend(declared);
    sort_by_location(&mut findings);
    unreadable.extend(unreadable_manifests);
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
        unreadable,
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

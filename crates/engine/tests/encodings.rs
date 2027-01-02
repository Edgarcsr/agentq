//! Source files that are not UTF-8. They are written here, and not kept as
//! fixtures, so that no editor converts them by accident.

use engine::analysis::{Analysis, analyze_directory};
use engine::i18n::Lang;
use std::fs;
use std::path::PathBuf;

struct Project(PathBuf);

impl Project {
    fn new(name: &str) -> Project {
        let dir = std::env::temp_dir().join(format!("agentq-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Project(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        fs::write(self.0.join(name), bytes).unwrap();
    }

    fn analyze(&self) -> Analysis {
        analyze_directory(&self.0, Lang::En)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const PYTHON: &str = "# verificação\nimport hashlib\nhashlib.md5(dados)  # não\n";

#[test]
fn files_in_other_encodings_are_analyzed() {
    let project = Project::new("encodings");
    let latin1: Vec<u8> = PYTHON.chars().map(|c| c as u8).collect();
    let utf16 = PYTHON.encode_utf16().flat_map(u16::to_le_bytes);
    project.write("latin1.py", &latin1);
    project.write("mark.py", &[b"\xEF\xBB\xBF", PYTHON.as_bytes()].concat());
    project.write("utf16.py", &[vec![0xFF, 0xFE], utf16.collect()].concat());
    project.write(
        "package.json",
        b"\xEF\xBB\xBF{ \"dependencies\": { \"node-rsa\": \"1\" } }",
    );

    let analysis = project.analyze();
    assert!(analysis.unreadable.is_empty());
    assert!(!analysis.nothing_analyzed());
    let python: Vec<_> = analysis
        .assessments
        .iter()
        .map(|a| &a.finding)
        .filter(|finding| finding.algorithm == "md5")
        .collect();
    assert_eq!(python.len(), 3);
    for finding in python {
        assert_eq!(finding.line, 3);
        assert_eq!(finding.snippet, "hashlib.md5(dados)");
    }
    assert!(
        analysis
            .assessments
            .iter()
            .any(|a| a.finding.algorithm == "rsa")
    );
}

#[test]
fn a_binary_file_is_unreadable_and_not_clean() {
    let project = Project::new("binary");
    project.write("video.ts", &[0x47, 0x00, 0xFF, 0x10]);
    project.write("package.json", &[0x00, 0xFF]);
    project.write("main.rs", b"fn main() {}");

    let analysis = project.analyze();
    assert_eq!(analysis.unreadable.len(), 2);
    assert_eq!(analysis.unreadable_sources(), 1);
    assert!(analysis.manifests.is_empty());
    assert!(analysis.nothing_analyzed());

    project.write("a.py", b"print()");
    assert!(!project.analyze().nothing_analyzed());
}

#[test]
fn a_project_without_source_files_has_nothing_to_analyze() {
    let project = Project::new("empty");
    project.write("notes.txt", b"");
    assert!(!project.analyze().nothing_analyzed());
}

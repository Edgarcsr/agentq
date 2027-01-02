use engine::detect::Language;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("tests/fixtures")
        .join(name)
}

/// Runs the binary on one fixture repo and returns its detected files as
/// `(language label, path relative to the fixture root)`, sorted for stable comparison.
fn run_program(name: &str) -> Vec<(String, String)> {
    let root = fixture(name);
    let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
        .arg(&root)
        .output()
        .expect("failed to run agentq");
    assert!(
        output.status.success(),
        "agentq failed on {}: {}",
        name,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("output is not UTF-8");
    let root_prefix = format!("{}/", root.display());
    let mut results: Vec<(String, String)> = stdout
        .lines()
        .filter_map(|line| {
            let (label_and_percent, path) = line.split_once("%  ")?;
            let label = label_and_percent.split_whitespace().next()?;
            let relative = path.strip_prefix(&root_prefix)?;
            Some((label.to_string(), relative.to_string()))
        })
        .collect();
    results.sort();
    results
}

fn expected(label: &str, relative: &str) -> (String, String) {
    (label.to_string(), relative.to_string())
}

#[test]
fn finds_python_files_in_nested_directories() {
    assert_eq!(
        run_program("python_project"),
        vec![expected("Python", "pkg/app.py")]
    );
}

#[test]
fn finds_java_files() {
    assert_eq!(
        run_program("java_crypto"),
        vec![
            expected("Java", "ClassicCrypto.java"),
            expected("Java", "SafeCrypto.java"),
        ]
    );
}

#[test]
fn skips_node_modules() {
    assert_eq!(
        run_program("js_with_node_modules"),
        vec![expected("JS/TS", "index.ts")]
    );
}

#[test]
fn respects_gitignore_and_ignores_unsupported_extensions() {
    assert_eq!(run_program("gitignored"), vec![expected("Go", "main.go")]);
}

#[test]
fn javascript_and_typescript_share_one_language() {
    assert_eq!(
        Language::from_extension("js"),
        Language::from_extension("tsx")
    );
    assert_eq!(
        Language::from_extension("mjs"),
        Some(Language::JavaScriptTypeScript)
    );
}

#[test]
fn percentage_is_the_share_of_files_per_language() {
    let root = fixture("mixed_languages");
    let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
        .arg(&root)
        .output()
        .expect("failed to run agentq");
    let stdout = String::from_utf8(output.stdout).expect("output is not UTF-8");

    let percent_of = |label: &str| -> Vec<String> {
        stdout
            .lines()
            .filter(|line| line.starts_with(label))
            .map(|line| line.split_whitespace().nth(1).unwrap().to_string())
            .collect()
    };
    assert_eq!(percent_of("Python"), vec!["75.0%", "75.0%", "75.0%"]);
    assert_eq!(percent_of("Go"), vec!["25.0%"]);
}

#[test]
fn says_which_languages_were_not_analyzed() {
    let run = |args: &[&str]| -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
            .env("AGENTQ_HOME", "/nonexistent/agentq-tests")
            .arg(fixture("mixed_languages"))
            .args(["--lang", "en"])
            .args(args)
            .output()
            .expect("failed to run agentq");
        String::from_utf8(output.stdout).expect("output is not UTF-8")
    };
    let note = "Languages listed but not analyzed yet";
    assert!(run(&[]).contains(&format!("{note}: Go (1)")));
    assert!(run(&["-f", "md"]).contains(&format!("**{note}:** Go (1)")));

    let report: serde_json::Value = serde_json::from_str(&run(&["-f", "json"])).unwrap();
    let languages = &report["summary"]["languages"];
    assert_eq!(languages["Python"]["analyzed"], true);
    assert_eq!(languages["Go"]["analyzed"], false);
}

#[test]
fn recognizes_commonjs_and_module_typescript_extensions() {
    for extension in ["cjs", "mts", "cts"] {
        assert_eq!(
            Language::from_extension(extension),
            Some(Language::JavaScriptTypeScript),
            "{extension}"
        );
    }
}

#[test]
fn skips_build_output_and_coverage_directories() {
    assert_eq!(
        run_program("node_extensions"),
        vec![
            expected("JS/TS", "legacy.cjs"),
            expected("JS/TS", "typed.cts"),
            expected("JS/TS", "typed.mts"),
        ]
    );
}

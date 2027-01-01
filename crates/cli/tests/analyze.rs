use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("tests/fixtures")
        .join(name)
}

fn run(args: &[&str], fixture_name: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentq"))
        .env("AGENTQ_HOME", "/nonexistent/agentq-tests")
        .arg(fixture(fixture_name))
        .args(args)
        .output()
        .expect("failed to run agentq")
}

fn json_report(fixture_name: &str, args: &[&str]) -> Value {
    let mut all = vec!["--format", "json"];
    all.extend_from_slice(args);
    let output = run(&all, fixture_name);
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).expect("output is not JSON")
}

/// `(algorithm, purpose, urgency, file relative to the fixture, line, column)` per finding.
fn summarize(report: &Value) -> Vec<(String, String, String, String, u64, u64)> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|assessment| {
            let finding = &assessment["finding"];
            let file = finding["file"].as_str().unwrap();
            (
                finding["algorithm"].as_str().unwrap().to_string(),
                finding["purpose"].as_str().unwrap().to_string(),
                assessment["urgency"].as_str().unwrap().to_string(),
                file.rsplit("node_crypto/").next().unwrap().to_string(),
                finding["line"].as_u64().unwrap(),
                finding["column"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn row(
    algorithm: &str,
    purpose: &str,
    urgency: &str,
    file: &str,
    line: u64,
    column: u64,
) -> (String, String, String, String, u64, u64) {
    (
        algorithm.into(),
        purpose.into(),
        urgency.into(),
        file.into(),
        line,
        column,
    )
}

#[test]
fn json_report_lists_findings_most_urgent_first() {
    let report = json_report("node_crypto", &[]);
    assert_eq!(report["summary"]["files"], 2);
    assert_eq!(report["summary"]["findings"], 5);
    assert_eq!(
        summarize(&report),
        vec![
            row("rsa", "encryption", "high", "server.js", 3, 35),
            row("rsa", "encryption", "high", "server.js", 12, 10),
            row("ecdh", "key_exchange", "high", "session.ts", 5, 16),
            row("sha1", "hash", "low", "server.js", 8, 10),
            row("aes-256", "encryption", "none", "session.ts", 8, 18),
        ]
    );
}

#[test]
fn recommendations_follow_the_purpose() {
    let report = json_report("node_crypto", &[]);
    let ecdh = &report["findings"][2];
    assert_eq!(ecdh["recommendations"][0]["id"], "ml-kem");
    assert!(ecdh["advice"][0].as_str().unwrap().contains("hybrid"));
}

#[test]
fn hide_safe_drops_safe_findings() {
    let report = json_report("node_crypto", &["--hide-safe"]);
    assert_eq!(report["summary"]["findings"], 4);
}

#[test]
fn min_confidence_keeps_certain_calls_whose_purpose_was_inferred() {
    // The purpose of the RSA key at server.js:3 is inferred, the call is not.
    let report = json_report("node_crypto", &["--min-confidence", "high"]);
    assert_eq!(report["summary"]["findings"], 5);
    let key = &report["findings"][0]["finding"];
    assert_eq!(key["line"], 3);
    assert_eq!(key["confidence"], "high");
    assert_eq!(key["purpose_confidence"], "medium");
}

#[test]
fn text_and_markdown_formats_mention_the_findings() {
    let text = String::from_utf8(run(&[], "node_crypto").stdout).unwrap();
    assert!(text.contains("[HIGH] RSA (encryption) 2048-bit"));
    assert!(text.contains("Replace with: ML-KEM"));

    let markdown = String::from_utf8(run(&["-f", "md"], "node_crypto").stdout).unwrap();
    assert!(markdown.starts_with("# agentq report"));
    assert!(markdown.contains("## Findings"));
}

#[test]
fn output_flag_writes_the_report_to_a_file() {
    let dir = std::env::temp_dir().join(format!("agentq-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("report.md");
    let output = run(
        &["--format", "markdown", "--output", target.to_str().unwrap()],
        "node_crypto",
    );
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        std::fs::read_to_string(&target)
            .unwrap()
            .starts_with("# agentq report")
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn directories_without_crypto_report_nothing() {
    let report = json_report("python_project", &[]);
    assert_eq!(report["summary"]["findings"], 0);
}

#[test]
fn missing_directory_is_an_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
        .env("AGENTQ_HOME", "/nonexistent/agentq-tests")
        .arg("/definitely/not/here")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("not a directory"));
}

#[test]
fn tui_without_a_terminal_explains_what_to_do() {
    // Tests capture stdout, so the interface cannot start.
    let output = run(&["--tui"], "node_crypto");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("needs a terminal"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[test]
fn tui_cannot_be_combined_with_fail_on() {
    // The interface never fails a build, so the flag must not look accepted.
    let output = run(&["--tui", "--fail-on", "high"], "node_crypto");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
}

#[test]
fn tui_cannot_be_combined_with_a_report_format() {
    let output = run(&["--tui", "--format", "json"], "node_crypto");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
}

#[test]
fn sample_shop_covers_every_urgency_level() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("samples/node-shop");
    let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
        .env("AGENTQ_HOME", "/nonexistent/agentq-tests")
        .arg(&root)
        .args(["--format", "json"])
        .output()
        .expect("failed to run agentq");
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();

    assert_eq!(report["summary"]["files"], 10);
    // 22 uses in the code, plus 5 from the dependencies in package.json
    // (node-forge: RSA and Ed25519; @noble/post-quantum: ML-KEM, ML-DSA, SLH-DSA).
    assert_eq!(report["summary"]["findings"], 27);
    assert_eq!(report["manifests"].as_array().unwrap().len(), 1);
    let urgency = &report["summary"]["by_urgency"];
    // The RSA that node-forge declares in package.json is medium, not high: a
    // dependency says what the code could do, not what it does. Signatures
    // are medium while x + y = 3 + 5 is within the years left until the 2035
    // disallowance, and become high as it draws near.
    let (high, medium) = (
        urgency["high"].as_u64().unwrap(),
        urgency["medium"].as_u64().unwrap(),
    );
    assert!(high >= 6);
    assert_eq!(high + medium, 14);
    assert_eq!(urgency["low"], 2);
    assert_eq!(urgency["none"], 11);
}

#[test]
fn tui_without_a_path_also_needs_a_terminal() {
    let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
        .env("AGENTQ_HOME", "/nonexistent/agentq-tests")
        .arg("--tui")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs a terminal"));
}

#[test]
fn without_a_path_a_report_analyzes_the_current_folder() {
    let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
        .env("AGENTQ_HOME", "/nonexistent/agentq-tests")
        .current_dir(fixture("node_crypto"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["summary"]["findings"], 5);
}

/// Runs the binary on the fixture with a controlled locale.
fn run_with_locale(locale: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentq"));
    command
        .env("AGENTQ_HOME", "/nonexistent/agentq-tests")
        .arg(fixture("node_crypto"))
        .args(args)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG");
    if let Some(locale) = locale {
        command.env("LANG", locale);
    }
    command.output().expect("failed to run agentq")
}

fn stdout_of(output: Output) -> String {
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn lang_flag_switches_the_report_to_portuguese() {
    let text = stdout_of(run_with_locale(None, &["--lang", "pt-BR"]));
    for expected in [
        "Relatório do agentq para",
        "[ALTA] RSA (cifragem)",
        "Por quê:",
        "Substituir por: ML-KEM",
        "Esquema híbrido".to_lowercase().as_str(),
    ] {
        assert!(
            text.to_lowercase().contains(&expected.to_lowercase()),
            "missing `{expected}` in:\n{text}"
        );
    }
    // The labels and the description of each algorithm are translated.
    assert!(!text.contains("Replace with:"));
    assert!(!text.contains("Security rests on integer factoring"));
    assert!(text.contains("A segurança depende da fatoração de inteiros"));
}

#[test]
fn the_language_is_detected_from_the_environment() {
    let portuguese = stdout_of(run_with_locale(Some("pt_BR.UTF-8"), &[]));
    assert!(portuguese.contains("Relatório do agentq"), "{portuguese}");

    let english = stdout_of(run_with_locale(Some("de_DE.UTF-8"), &[]));
    assert!(english.contains("agentq report for"), "{english}");
    let english = stdout_of(run_with_locale(None, &[]));
    assert!(english.contains("agentq report for"), "{english}");
}

#[test]
fn the_flag_wins_over_the_environment() {
    let english = stdout_of(run_with_locale(Some("pt_BR.UTF-8"), &["--lang", "en"]));
    assert!(english.contains("agentq report for"), "{english}");
}

#[test]
fn json_keeps_its_field_names_and_says_the_language() {
    let report: Value = serde_json::from_str(&stdout_of(run_with_locale(
        None,
        &["--format", "json", "--lang", "pt"],
    )))
    .unwrap();
    assert_eq!(report["language"], "pt-BR");
    // Machine-readable values stay the same; only the prose is translated.
    assert_eq!(report["findings"][0]["urgency"], "high");
    assert_eq!(report["findings"][0]["finding"]["purpose"], "encryption");
    assert!(
        report["findings"][0]["explanation"]
            .as_str()
            .unwrap()
            .contains("colher agora")
    );
}

#[test]
fn markdown_is_translated_too() {
    let markdown = stdout_of(run_with_locale(
        None,
        &["--format", "md", "--lang", "pt-BR"],
    ));
    assert!(markdown.starts_with("# Relatório do agentq"), "{markdown}");
    assert!(markdown.contains("## Achados"));
}

#[test]
fn an_unknown_language_is_rejected() {
    let output = run_with_locale(None, &["--lang", "klingon"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown language"));
}

fn exchanges_of(report: &Value) -> Vec<(i64, String)> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|assessment| assessment["finding"]["purpose"] == "key_exchange")
        // Algorithms with a NIST IR 8547 disallowance, where Mosca's inequality applies.
        .filter_map(|assessment| {
            let margin = assessment["margin_years"].as_i64()?;
            Some((margin, assessment["urgency"].as_str().unwrap().to_string()))
        })
        .collect()
}

#[test]
fn the_mosca_years_on_the_command_line_decide_the_urgency() {
    let default = exchanges_of(&json_report("node_crypto", &[]));
    assert!(!default.is_empty());
    assert!(default.iter().all(|(_, urgency)| urgency == "high"));

    // Data that need not stay secret, migrated in two years: the margin is
    // x + y = 10 + 5 - (0 + 2) = 13 years smaller, and the urgency follows it
    // (late is high, short by less than the 3-year window is medium, else low).
    let short_lived = exchanges_of(&json_report(
        "node_crypto",
        &["--confidentiality-years", "0", "--migration-years", "2"],
    ));
    assert_eq!(short_lived.len(), default.len());
    for ((default_margin, _), (margin, urgency)) in default.iter().zip(&short_lived) {
        assert_eq!(*margin, default_margin - 13);
        let expected = match margin {
            m if *m > 0 => "high",
            m if *m > -3 => "medium",
            _ => "low",
        };
        assert_eq!(urgency, expected);
    }

    // With nothing to protect and an instant migration, the years left until
    // the 2035 disallowance keep even key exchange from being high.
    let relaxed = exchanges_of(&json_report(
        "node_crypto",
        &["--confidentiality-years", "0", "--migration-years", "0"],
    ));
    assert!(!relaxed.is_empty());
    assert!(relaxed.iter().all(|(_, urgency)| urgency != "high"));
}

#[test]
fn the_saved_mosca_years_are_used_unless_a_flag_gives_others() {
    let home = std::env::temp_dir().join(format!("agentq-years-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("config.toml"),
        "[mosca]\nconfidentiality_years = 0\nmigration_years = 2\n",
    )
    .unwrap();
    let margins = |args: &[&str]| -> Vec<i64> {
        let output = Command::new(env!("CARGO_BIN_EXE_agentq"))
            .env("AGENTQ_HOME", &home)
            .arg(fixture("node_crypto"))
            .args(["--format", "json"])
            .args(args)
            .output()
            .expect("failed to run agentq");
        assert!(output.status.success());
        let report = serde_json::from_slice(&output.stdout).unwrap();
        exchanges_of(&report).iter().map(|(m, _)| *m).collect()
    };
    let default = exchanges_of(&json_report("node_crypto", &[]));
    assert!(!default.is_empty());
    let less = |years: i64| -> Vec<i64> { default.iter().map(|(m, _)| m - years).collect() };

    // x + y goes from 10 + 5 to 0 + 2 with the file, and to 10 + 2 with the flag.
    assert_eq!(margins(&[]), less(13));
    assert_eq!(margins(&["--confidentiality-years", "10"]), less(3));
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn java_flows_through_scanning_assessment_and_json_reporting() {
    let report = json_report("java_crypto", &["--lang", "en"]);
    assert_eq!(report["summary"]["files"], 2);
    assert_eq!(report["summary"]["findings"], 9);
    assert_eq!(report["summary"]["languages"]["Java"]["files"], 2);
    let findings = report["findings"].as_array().unwrap();
    let ecdh = findings
        .iter()
        .find(|a| a["finding"]["algorithm"] == "ecdh")
        .unwrap();
    assert_eq!(ecdh["nist_status"], "acceptable");
    assert_eq!(ecdh["attack"], "shor");
    assert_eq!(ecdh["urgency"], "high");
    assert_eq!(ecdh["recommendations"][0]["id"], "ml-kem");
    let rsa = findings
        .iter()
        .find(|a| a["finding"]["key_size"] == 2048)
        .unwrap();
    assert_eq!(rsa["finding"]["purpose"], "signature");
    assert_eq!(rsa["finding"]["confidence"], "high");
    assert_eq!(rsa["finding"]["purpose_confidence"], "medium");
    assert_eq!(rsa["finding"]["line"], 10);
    assert_eq!(rsa["finding"]["column"], 19);
    assert_eq!(rsa["recommendations"][0]["id"], "ml-dsa");
    // Hidden: ML-KEM, ML-DSA and the three AES uses, which have no urgency.
    assert_eq!(
        json_report("java_crypto", &["--hide-safe"])["summary"]["findings"],
        4
    );
    // The purpose of the RSA key is inferred, the call that creates it is not.
    assert_eq!(
        json_report("java_crypto", &["--min-confidence", "high"])["summary"]["findings"],
        9
    );
}

#[test]
fn java_reports_translate_prose_and_preserve_machine_readable_findings() {
    let english = json_report("java_crypto", &["--lang", "en"]);
    let portuguese = json_report("java_crypto", &["--lang", "pt-BR"]);
    assert_eq!(portuguese["language"], "pt-BR");
    assert_eq!(english["summary"], portuguese["summary"]);
    for (en, pt) in english["findings"]
        .as_array()
        .unwrap()
        .iter()
        .zip(portuguese["findings"].as_array().unwrap())
    {
        assert_eq!(en["finding"], pt["finding"]);
        assert_eq!(en["nist_status"], pt["nist_status"]);
        assert_eq!(en["urgency"], pt["urgency"]);
        assert_eq!(en["recommendations"], pt["recommendations"]);
    }
    let ecdh = portuguese["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["finding"]["algorithm"] == "ecdh")
        .unwrap();
    assert!(
        ecdh["explanation"]
            .as_str()
            .unwrap()
            .contains("colher agora")
    );
    assert!(ecdh["advice"][0].as_str().unwrap().contains("híbrido"));
}

#[test]
fn java_findings_appear_in_text_and_markdown_in_both_languages() {
    for (lang, rsa_label, aes_label, title) in [
        (
            "en",
            "RSA (signature) 2048-bit",
            "AES-128 (encryption) 128-bit",
            "# agentq report",
        ),
        (
            "pt-BR",
            "RSA (assinatura) 2048-bit",
            "AES-128 (cifragem) 128-bit",
            "# Relatório do agentq",
        ),
    ] {
        let text = stdout_of(run(&["--lang", lang], "java_crypto"));
        assert!(text.contains(rsa_label), "{text}");
        assert!(text.contains(aes_label), "{text}");
        let markdown = stdout_of(run(&["-f", "md", "--lang", lang], "java_crypto"));
        assert!(markdown.starts_with(title), "{markdown}");
        assert!(markdown.contains("ClassicCrypto.java:10:19"));
        assert!(markdown.contains("ML-KEM"));
    }
}

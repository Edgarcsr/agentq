use engine::analysis::analyze_files;
use engine::detect::scan_source_files;
use engine::finding::Purpose;
use engine::knowledge::KnowledgeBase;
use eval::evaluate;
use std::path::Path;

fn corpus() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("eval/corpus/node")
}

fn python_corpus() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("eval/corpus/python")
}

/// Regression guard for the quality measured on the annotated Node corpus.
/// If the analyzer gets better, raise the thresholds; if it gets worse, fix it.
#[test]
fn node_corpus_quality_does_not_regress() {
    let evaluation = evaluate(&corpus());
    assert_eq!(evaluation.files, 14);
    assert_eq!(evaluation.expected, 70);

    let tool = &evaluation.tool.overall;
    assert!(tool.precision().unwrap() >= 0.99, "{tool:?}");
    assert!(tool.recall().unwrap() >= 0.95, "{tool:?}");

    let baseline = evaluation.baseline.overall.f1().unwrap();
    assert!(
        tool.f1().unwrap() > baseline + 0.2,
        "agentq should clearly beat keyword search"
    );
}

/// The only misses are the documented limitations in `limitations.js`.
#[test]
fn node_corpus_misses_are_the_documented_limitations() {
    let evaluation = evaluate(&corpus());
    let missed: Vec<_> = evaluation
        .tool
        .missed
        .iter()
        .map(|(file, line, algorithm)| (file.as_str(), *line, algorithm.as_str()))
        .collect();
    assert_eq!(
        missed,
        vec![("limitations.js", 7, "md5"), ("limitations.js", 10, "rsa")]
    );
    assert!(evaluation.tool.spurious.is_empty());
}

#[test]
fn node_corpus_purposes_are_mostly_right() {
    let evaluation = evaluate(&corpus());
    assert!(evaluation.purpose_total >= 40);
    assert!(evaluation.purpose_correct * 100 >= evaluation.purpose_total * 90);
}

/// The rules and the knowledge base must agree on what each algorithm is for.
#[test]
fn every_reported_purpose_is_allowed_by_the_knowledge_base() {
    let every_corpus = corpus().parent().unwrap().to_path_buf();
    let findings = analyze_files(&scan_source_files(&every_corpus));
    assert!(!findings.is_empty());
    for finding in findings {
        // `unrecognized` algorithms are not in the knowledge base.
        let Some(algorithm) = KnowledgeBase::embedded().get(&finding.algorithm) else {
            continue;
        };
        assert!(
            finding.purpose == Purpose::Unknown || algorithm.purposes.contains(&finding.purpose),
            "{finding:?}"
        );
    }
}

#[test]
fn python_corpus_compares_semantic_and_lexical_detection() {
    let evaluation = evaluate(&python_corpus());
    assert_eq!(evaluation.files, 3);
    assert_eq!(evaluation.expected, 2);
    assert!(evaluation.tool.spurious.is_empty());
    assert_eq!(evaluation.tool.overall.precision(), Some(1.0));
    assert_eq!(evaluation.tool.overall.recall(), Some(1.0));

    let lexical = evaluation.python_lexical.expect("Python lexical baseline");
    assert_eq!(lexical.overall.true_positives, 2);
    assert_eq!(lexical.overall.false_negatives, 0);
    assert_eq!(lexical.overall.false_positives, 1);
    assert!(
        lexical
            .spurious
            .contains(&("lookalike.py".into(), 1, "rsa".into()))
    );
}

#[test]
fn java_corpus_quality_and_documented_limitations_do_not_regress() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("eval/corpus/java");
    let evaluation = evaluate(&root);
    assert_eq!(evaluation.files, 8);
    assert_eq!(evaluation.expected, 49);
    assert_eq!(evaluation.tool.overall.true_positives, 47);
    assert!(evaluation.tool.spurious.is_empty());
    let missed: Vec<_> = evaluation
        .tool
        .missed
        .iter()
        .map(|(file, line, algorithm)| (file.as_str(), *line, algorithm.as_str()))
        .collect();
    assert_eq!(
        missed,
        [
            ("Limitations.java", 8, "md5"),
            ("Limitations.java", 10, "rsa")
        ]
    );
    assert_eq!(evaluation.purpose_total, 47);
    assert_eq!(evaluation.purpose_correct, 47);
    assert!(
        evaluation.tool.overall.f1().unwrap() > evaluation.baseline.overall.f1().unwrap() + 0.2
    );
}

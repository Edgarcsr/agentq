use super::{Report, implementations, key_size_label, names};
use crate::assess::Urgency;
use crate::i18n::fill;
use std::fmt::Write;

pub fn render(report: &Report) -> String {
    let lang = report.lang;
    let t = lang.t();
    let summary = report.summary();
    let mut out = String::new();

    writeln!(out, "{}", fill(t.report_title, &[("root", &report.root)])).unwrap();
    writeln!(
        out,
        "{}\n",
        fill(t.report_kb, &[("version", &report.knowledge_version)])
    )
    .unwrap();

    writeln!(out, "{}", t.report_files).unwrap();
    let labels = summary.languages.keys().map(|label| label.chars().count());
    let width = labels.max().unwrap_or(0).max(8);
    for (path, language) in report.files {
        writeln!(
            out,
            "{:<width$} {:>5.1}%  {}",
            language.label(),
            summary.languages[language.label()].percent,
            path.display()
        )
        .unwrap();
    }
    if !report.manifests.is_empty() {
        writeln!(out, "\n{}", t.report_manifests).unwrap();
        for manifest in report.manifests {
            writeln!(out, "  {}", manifest.display()).unwrap();
        }
    }
    writeln!(
        out,
        "\n{}",
        fill(
            t.report_files_detected,
            &[("n", &report.files.len()), ("root", &report.root)]
        )
    )
    .unwrap();
    let not_analyzed = summary.not_analyzed();
    if !not_analyzed.is_empty() {
        writeln!(
            out,
            "{}: {}",
            t.report_not_analyzed,
            not_analyzed.join(", ")
        )
        .unwrap();
    }
    if !report.unreadable.is_empty() {
        writeln!(out, "\n{}", t.report_unreadable).unwrap();
        for path in report.unreadable {
            writeln!(out, "  {}", path.display()).unwrap();
        }
    }

    writeln!(out, "\n{}", t.report_summary).unwrap();
    writeln!(
        out,
        "  {}",
        fill(t.report_uses_found, &[("n", &summary.findings)])
    )
    .unwrap();
    for (status, count) in &summary.by_nist_status {
        writeln!(out, "  {count:>4} {}", lang.nist_status_key(status)).unwrap();
    }
    if summary.findings > 0 {
        let urgent = summary.by_urgency.get("high").copied().unwrap_or(0);
        writeln!(
            out,
            "  {}",
            fill(t.report_need_urgent, &[("n", &format!("{urgent:>4}"))])
        )
        .unwrap();
    }

    if !report.unassessed.is_empty() {
        writeln!(out, "\n{}", t.report_unassessed).unwrap();
        for finding in report.unassessed {
            writeln!(
                out,
                "  {}:{}:{}  {}",
                finding.file.display(),
                finding.line,
                finding.column,
                finding.snippet
            )
            .unwrap();
        }
    }

    if report.assessments.is_empty() {
        return out;
    }
    writeln!(out, "\n{}", t.report_findings_ranked).unwrap();
    for assessment in report.sorted_assessments() {
        let finding = &assessment.finding;
        let mut certainty = format!(
            "{}: {}",
            t.confidence_label,
            lang.confidence(finding.confidence)
        );
        if let Some(confidence) = finding.inferred_purpose() {
            write!(
                certainty,
                ", {}: {}",
                t.purpose_inferred_label,
                lang.confidence(confidence)
            )
            .unwrap();
        }
        writeln!(
            out,
            "\n[{}] {} ({}) {} {}",
            lang.urgency(assessment.urgency).to_uppercase(),
            assessment.algorithm_name,
            lang.purpose(finding.purpose),
            key_size_label(finding.key_size),
            format_args!(
                "{}:{}:{}  ({certainty})",
                finding.file.display(),
                finding.line,
                finding.column
            )
        )
        .unwrap();
        writeln!(out, "    {}", finding.snippet).unwrap();
        if assessment.urgency == Urgency::None {
            continue;
        }
        writeln!(out, "    {}: {}", t.why, assessment.explanation).unwrap();
        let groups = assessment.replacements();
        let labels = lang.replace_with(&groups, Some(finding));
        for (label, group) in labels.iter().zip(&groups) {
            writeln!(out, "    {label}: {}", names(group, lang)).unwrap();
        }
        let implementations = implementations(&assessment.recommendations);
        if !implementations.is_empty() {
            writeln!(
                out,
                "    {}: {}",
                t.implementations,
                implementations.join(", ")
            )
            .unwrap();
        }
        for advice in &assessment.advice {
            writeln!(out, "    {}: {advice}", t.note).unwrap();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::fixtures;
    use super::*;
    use crate::detect::Language;
    use crate::finding::{Confidence, Purpose};
    use crate::i18n::Lang;

    #[test]
    fn text_report_lists_files_summary_and_findings() {
        let files = fixtures::files();
        let text = render(&fixtures::report(&files));
        assert!(text.contains("agentq report for project"));
        assert!(text.contains("JS/TS     50.0%  src/a.js"));
        assert!(text.contains("3 cryptographic use(s) found"));
        assert!(text.contains("[HIGH] ECDH (NIST curves) (key exchange) 256-bit src/b.ts:7:5"));
        assert!(text.contains("Replace with: ML-KEM (CRYSTALS-Kyber)"));
        // The urgent finding comes before the safe one.
        assert!(text.find("src/b.ts:7:5").unwrap() < text.find("src/a.js:10:5").unwrap());
    }

    #[test]
    fn languages_that_were_only_listed_are_named() {
        let mut files = fixtures::files();
        files.push(("App.m".into(), Language::ObjectiveC));
        let mut report = fixtures::report(&files);
        let text = render(&report);
        assert!(
            text.contains(
                "5 file(s) detected in project\n\
                 Languages listed but not analyzed yet: Go (1), Objective-C (1)\n\n\
                 Summary\n"
            ),
            "{text}"
        );
        // The longest name sets the width of its column.
        assert!(text.contains("Objective-C  20.0%  App.m\n"), "{text}");
        assert!(text.contains("JS/TS        40.0%  src/a.js\n"), "{text}");

        report.files = &files[..2];
        let text = render(&report);
        assert!(
            text.contains("2 file(s) detected in project\n\nSummary\n"),
            "{text}"
        );
    }

    #[test]
    fn an_inferred_purpose_has_its_own_confidence() {
        let files = fixtures::files();
        let mut report = fixtures::report(&files);
        report.assessments = fixtures::assessments_with_inferred_purpose();
        let text = render(&report);
        assert!(
            text.contains("src/a.js:3:5  (confidence: High, purpose inferred: Medium)"),
            "{text}"
        );
        // The call states this one, so only the detection is rated.
        assert!(
            text.contains("src/b.ts:7:5  (confidence: High)\n"),
            "{text}"
        );

        report.lang = crate::i18n::Lang::PtBr;
        let text = render(&report);
        assert!(
            text.contains("(confiança: Alta, inferência do propósito: Média)"),
            "{text}"
        );
    }

    #[test]
    fn an_inferred_purpose_comes_first_and_the_others_say_what_they_are_for() {
        let files = fixtures::files();
        let mut report = fixtures::report(&files);
        let mut lines = |purpose, confidence, lang| {
            report.lang = lang;
            report.assessments = vec![fixtures::rsa_key(purpose, confidence, lang)];
            let text = render(&report);
            let start = text.find("ML-").unwrap();
            let start = text[..start].rfind('\n').unwrap() + 1;
            let lines: Vec<String> = text[start..]
                .lines()
                .take_while(|line| line.contains(": ML-"))
                .map(|line| line.trim().to_string())
                .collect();
            lines
        };
        const KEM: &str = "ML-KEM (CRYSTALS-Kyber)";
        const SIGN: &str = "ML-DSA (CRYSTALS-Dilithium), SLH-DSA (SPHINCS+)";

        assert_eq!(
            lines(Purpose::Signature, Some(Confidence::High), Lang::En),
            [format!("Replace with: {SIGN}")]
        );
        assert_eq!(
            lines(Purpose::Signature, Some(Confidence::Low), Lang::En),
            [
                format!("Replace with (signature, inferred): {SIGN}"),
                format!("If used for key exchange: {KEM}"),
                format!("If used for encryption: {KEM} with a symmetric cipher"),
            ]
        );
        assert_eq!(
            lines(Purpose::Unknown, None, Lang::PtBr),
            [
                format!("Substituir por, se usado para troca de chaves: {KEM}"),
                format!("Se usado para cifragem: {KEM} com uma cifra simétrica"),
                format!("Se usado para assinatura: {SIGN}"),
            ]
        );
    }

    #[test]
    fn safe_findings_are_listed_without_advice() {
        let files = fixtures::files();
        let text = render(&fixtures::report(&files));
        let safe = &text[text.find("[NONE]").unwrap()..];
        assert!(!safe.contains("Why:"));
        assert!(!safe.contains("Replace with"));
    }

    #[test]
    fn empty_report_has_no_findings_section() {
        let report = Report {
            root: "empty".into(),
            files: &[],
            manifests: &[],
            assessments: vec![],
            knowledge_version: "t".into(),
            lang: crate::i18n::Lang::En,
            unassessed: &[],
            unreadable: &[],
        };
        let text = render(&report);
        assert!(text.contains("0 cryptographic use(s) found"));
        assert!(!text.contains("Findings"));
    }

    #[test]
    fn portuguese_report_translates_labels_and_advice() {
        let files = fixtures::files();
        let mut report = fixtures::report(&files);
        report.lang = crate::i18n::Lang::PtBr;
        report.assessments = crate::assess::assess_all(
            &fixtures::assessments()
                .iter()
                .map(|a| a.finding.clone())
                .collect::<Vec<_>>(),
            crate::knowledge::KnowledgeBase::embedded(),
            crate::i18n::Lang::PtBr,
        );
        let text = render(&report);
        for expected in [
            "Relatório do agentq para project",
            "base de conhecimento:",
            "4 arquivo(s) detectado(s) em project",
            "3 uso(s) de criptografia encontrado(s)",
            "aceitável",
            "precisam de atenção urgente",
            "Achados (mais urgentes primeiro)",
            "[ALTA] ECDH (NIST curves) (troca de chaves) 256-bit",
            "(confiança: Alta)",
            "Por quê:",
            "Substituir por: ML-KEM (CRYSTALS-Kyber)",
            "Nota:",
            "[NENHUMA]",
        ] {
            assert!(text.contains(expected), "missing `{expected}` in:\n{text}");
        }
        assert!(!text.contains("Replace with"), "{text}");
    }
}

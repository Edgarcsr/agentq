//! The tools the server offers.

use engine::analysis::analyze_directory_using;
use engine::assess::Urgency;
use engine::finding::Confidence;
use engine::i18n::Lang;
use engine::knowledge::KnowledgeBase;
use engine::mosca::Mosca;
use engine::report::{Format, Report, render};
use serde_json::{Value, json};
use std::path::Path;
use store::config::Settings;

pub fn list() -> Value {
    json!([
        {
            "name": "scan",
            "description": "Scan a directory for cryptography that a quantum computer can break. \
                Returns a JSON report, most urgent first, with the NIST status, the urgency \
                from it and Mosca's inequality and post-quantum alternatives. Only some languages \
                are analyzed: before calling a project clean, check `summary.languages` for any \
                with `analyzed` false, and `unreadable` for files that could not be read.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory to scan." },
                    "min_confidence": {
                        "type": "string",
                        "enum": ["low", "medium", "high"],
                        "description": "Leave out uses whose detection is less certain than this. \
                            An uncertain purpose (`purpose_confidence` in the report) does not \
                            leave a use out.",
                    },
                    "hide_safe": { "type": "boolean", "description": "Leave out uses with no urgency." },
                    "lang": { "type": "string", "description": "en or pt-BR." },
                    "confidentiality_years": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Years the encrypted data must stay secret. Leave out to \
                            use the user's saved years, or 10 when none are saved.",
                    },
                    "authenticity_years": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Years a signature, hash, MAC or derived key must stay \
                            trustworthy. Leave out to use the user's saved years, or 3 when none \
                            are saved.",
                    },
                    "migration_years": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Years the migration takes. Leave out to use the user's \
                            saved years, or 5 when none are saved.",
                    },
                },
                "required": ["path"],
            },
        },
        {
            "name": "explain_algorithm",
            "description": "Explain why an algorithm is or is not a problem against quantum \
                computers, and what to move to.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "algorithm": { "type": "string", "description": "Id such as rsa or ecdh." },
                    "lang": { "type": "string", "description": "en or pt-BR." },
                },
                "required": ["algorithm"],
            },
        },
    ])
}

pub fn call(name: &str, arguments: &Value) -> Value {
    let outcome = match name {
        "scan" => scan(arguments),
        "explain_algorithm" => explain(arguments),
        _ => Err(format!("unknown tool `{name}`")),
    };
    let (text, is_error) = match outcome {
        Ok(text) => (text, false),
        Err(message) => (message, true),
    };
    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
}

fn lang(arguments: &Value) -> Result<Lang, String> {
    match arguments["lang"].as_str() {
        None => Ok(Lang::En),
        Some(tag) => Lang::parse(tag).ok_or_else(|| format!("unknown language `{tag}`")),
    }
}

fn years(arguments: &Value, key: &str, default: u32) -> u32 {
    let given = arguments[key].as_u64();
    given.map_or(default, |years| years.min(u64::from(u32::MAX)) as u32)
}

/// The saved years, with the ones given in the call on top.
fn mosca(arguments: &Value) -> Mosca {
    let base = Settings::load().mosca.unwrap_or_default();
    Mosca {
        confidentiality_years: years(
            arguments,
            "confidentiality_years",
            base.confidentiality_years,
        ),
        authenticity_years: years(arguments, "authenticity_years", base.authenticity_years),
        migration_years: years(arguments, "migration_years", base.migration_years),
        ..base
    }
}

fn scan(arguments: &Value) -> Result<String, String> {
    let path = arguments["path"].as_str().ok_or("`path` is required")?;
    if !Path::new(path).is_dir() {
        return Err(format!("`{path}` is not a directory"));
    }
    let lang = lang(arguments)?;
    let min_confidence = match arguments["min_confidence"].as_str() {
        None | Some("low") => Confidence::Low,
        Some("medium") => Confidence::Medium,
        Some("high") => Confidence::High,
        Some(other) => return Err(format!("unknown confidence `{other}`")),
    };

    let analysis = analyze_directory_using(Path::new(path), lang, false, &mosca(arguments));
    let mut assessments = analysis.assessments;
    assessments.retain(|assessment| assessment.finding.confidence >= min_confidence);
    if arguments["hide_safe"].as_bool().unwrap_or(false) {
        assessments.retain(|assessment| assessment.urgency != Urgency::None);
    }
    let report = Report {
        root: path.to_string(),
        files: &analysis.files,
        manifests: &analysis.manifests,
        assessments,
        unassessed: &analysis.unassessed,
        unreadable: &analysis.unreadable,
        knowledge_version: KnowledgeBase::embedded().version.clone(),
        lang,
    };
    Ok(render(&report, Format::Json))
}

fn explain(arguments: &Value) -> Result<String, String> {
    let id = arguments["algorithm"]
        .as_str()
        .ok_or("`algorithm` is required")?;
    let lang = lang(arguments)?;
    let knowledge = KnowledgeBase::embedded();
    let algorithm = knowledge
        .get(id)
        .ok_or_else(|| format!("`{id}` is not in the knowledge base"))?;
    let mut text = format!(
        "{} ({}): {:?} NIST status, {:?} attack.\n{}",
        algorithm.name,
        algorithm.id,
        algorithm.nist_status,
        algorithm.attack,
        algorithm.rationale(lang),
    );
    let alternatives: Vec<&str> = algorithm
        .pqc_alternatives
        .iter()
        .map(String::as_str)
        .collect();
    if !alternatives.is_empty() {
        text.push_str(&format!("\nAlternatives: {}.", alternatives.join(", ")));
    }
    let notes = algorithm.notes(lang);
    if !notes.is_empty() {
        text.push_str(&format!("\n{notes}"));
    }
    Ok(text)
}

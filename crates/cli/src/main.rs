use clap::{Parser, ValueEnum};
use engine::analysis::{analyze_directory_using, language_counts};
use engine::assess::Urgency;
use engine::finding::Confidence;
use engine::i18n::{Lang, fill};
use engine::knowledge::KnowledgeBase;
use engine::mosca::Mosca;
use engine::report::{Format, Report, render};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

/// Find cryptography that quantum computers can break and suggest
/// post-quantum alternatives.
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Directory to analyze (the current one, or with --tui a folder to pick).
    path: Option<PathBuf>,

    /// Report format.
    #[arg(short, long, value_enum, default_value_t = FormatArg::Text)]
    format: FormatArg,

    /// Write the report to a file instead of standard output.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Drop findings whose detection is less certain than this. An uncertain
    /// purpose does not drop a finding.
    #[arg(long, value_enum, default_value_t = ConfidenceArg::Low)]
    min_confidence: ConfidenceArg,

    /// Leave out uses with no urgency (acceptable to NIST, nothing scheduled).
    #[arg(long)]
    hide_safe: bool,

    /// Look inside test folders and test files too (left out by default).
    #[arg(long)]
    include_tests: bool,

    /// Exit with status 3 when a use at least this urgent is found, or 4 when
    /// there are source files but none could be analyzed (for CI).
    #[arg(long, value_enum, value_name = "URGENCY")]
    fail_on: Option<UrgencyArg>,

    /// Years the data protected by key exchange and encryption must stay secret
    /// (Mosca's x for confidentiality; default 10).
    #[arg(long, value_name = "YEARS")]
    confidentiality_years: Option<u32>,

    /// Years a signature, hash, MAC or derived key must stay trustworthy
    /// (Mosca's x for authenticity; default 3).
    #[arg(long, value_name = "YEARS")]
    authenticity_years: Option<u32>,

    /// Years the migration takes (Mosca's y; default 5).
    #[arg(long, value_name = "YEARS")]
    migration_years: Option<u32>,

    /// Language of the interface and reports: en or pt-BR (default: from the
    /// environment, else en).
    #[arg(long, value_parser = parse_lang)]
    lang: Option<Lang>,

    /// Draw icons from a Nerd Font in the interface (also on with the
    /// AGENTQ_NERD_FONT environment variable). Needs that font in the terminal.
    #[arg(long)]
    nerd_font: bool,

    /// Browse the findings in an interactive terminal interface.
    #[arg(short, long, conflicts_with_all = ["format", "output", "fail_on"])]
    tui: bool,
}

impl Args {
    /// The saved years, with the ones given on the command line on top.
    fn mosca(&self, saved: Option<Mosca>) -> Mosca {
        let base = saved.unwrap_or_default();
        Mosca {
            confidentiality_years: self
                .confidentiality_years
                .unwrap_or(base.confidentiality_years),
            authenticity_years: self.authenticity_years.unwrap_or(base.authenticity_years),
            migration_years: self.migration_years.unwrap_or(base.migration_years),
            ..base
        }
    }
}

fn parse_lang(tag: &str) -> Result<Lang, String> {
    Lang::parse(tag).ok_or_else(|| format!("unknown language `{tag}`; use en or pt-BR"))
}

#[derive(Clone, Copy, ValueEnum)]
enum FormatArg {
    Text,
    Json,
    #[value(alias = "md")]
    Markdown,
    /// SARIF 2.1.0, for GitHub code scanning and other CI tools.
    Sarif,
    /// CycloneDX 1.6 cryptographic bill of materials.
    Cbom,
}

#[derive(Clone, Copy, ValueEnum)]
enum UrgencyArg {
    Low,
    Medium,
    High,
}

impl From<UrgencyArg> for Urgency {
    fn from(arg: UrgencyArg) -> Urgency {
        match arg {
            UrgencyArg::Low => Urgency::Low,
            UrgencyArg::Medium => Urgency::Medium,
            UrgencyArg::High => Urgency::High,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ConfidenceArg {
    Low,
    Medium,
    High,
}

impl From<FormatArg> for Format {
    fn from(arg: FormatArg) -> Format {
        match arg {
            FormatArg::Text => Format::Text,
            FormatArg::Json => Format::Json,
            FormatArg::Markdown => Format::Markdown,
            FormatArg::Sarif => Format::Sarif,
            FormatArg::Cbom => Format::Cbom,
        }
    }
}

impl From<ConfidenceArg> for Confidence {
    fn from(arg: ConfidenceArg) -> Confidence {
        match arg {
            ConfidenceArg::Low => Confidence::Low,
            ConfidenceArg::Medium => Confidence::Medium,
            ConfidenceArg::High => Confidence::High,
        }
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    if let Some(path) = &args.path
        && !path.is_dir()
    {
        eprintln!("error: `{}` is not a directory", path.display());
        return ExitCode::from(2);
    }

    let settings = store::config::Settings::load();
    let lang = args
        .lang
        .or_else(|| settings.lang())
        .unwrap_or_else(Lang::detect);
    let mosca = args.mosca(settings.mosca);

    if args.tui {
        let from_env =
            std::env::var_os("AGENTQ_NERD_FONT").is_some_and(|v| !v.is_empty() && v != "0");
        tui::set_nerd_font(args.nerd_font || from_env);
        return match tui::run(
            args.path.as_deref(),
            args.hide_safe,
            args.min_confidence.into(),
            lang,
            tui::ScanOptions {
                include_tests: args.include_tests,
                mosca,
            },
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        };
    }

    let path = args.path.unwrap_or_else(|| PathBuf::from("."));
    let analysis = analyze_directory_using(&path, lang, args.include_tests, &mosca);

    let nothing_analyzed = analysis.nothing_analyzed();
    let skipped = lang.not_analyzed(
        &language_counts(&analysis.files),
        analysis.unreadable_sources(),
    );
    let unreadable_manifests = analysis.unreadable.len() - analysis.unreadable_sources();

    let min_confidence = Confidence::from(args.min_confidence);
    let mut assessments = analysis.assessments;
    assessments.retain(|assessment| assessment.finding.confidence >= min_confidence);
    if args.hide_safe {
        assessments.retain(|assessment| assessment.urgency != Urgency::None);
    }

    // Counted after the filters, so `--min-confidence` and `--hide-safe` also
    // decide what can fail a build.
    let failing = args.fail_on.map(Urgency::from).map_or(0, |threshold| {
        assessments
            .iter()
            .filter(|assessment| assessment.urgency >= threshold)
            .count()
    });

    let knowledge = KnowledgeBase::embedded();
    let report = Report {
        root: path.display().to_string(),
        files: &analysis.files,
        manifests: &analysis.manifests,
        assessments,
        unassessed: &analysis.unassessed,
        unreadable: &analysis.unreadable,
        knowledge_version: knowledge.version.clone(),
        lang,
    };
    let rendered = render(&report, args.format.into());

    match args.output {
        Some(path) => {
            if let Err(error) = fs::write(&path, rendered) {
                eprintln!("error: cannot write `{}`: {error}", path.display());
                return ExitCode::FAILURE;
            }
        }
        None => println!("{rendered}"),
    }
    if args.fail_on.is_none() {
        return ExitCode::SUCCESS;
    }
    // A build that passes must not hide what was never looked at.
    if let Some(skipped) = skipped {
        eprintln!("agentq: {skipped}");
    }
    if unreadable_manifests > 0 {
        let text = lang.t().unreadable_manifests;
        eprintln!("agentq: {}", fill(text, &[("n", &unreadable_manifests)]));
    }
    if failing > 0 {
        eprintln!(
            "agentq: {failing} use(s) at or above the --fail-on urgency; exiting with status 3"
        );
        return ExitCode::from(3);
    }
    if nothing_analyzed {
        eprintln!("agentq: {}", lang.t().nothing_analyzed);
        return ExitCode::from(4);
    }
    ExitCode::SUCCESS
}

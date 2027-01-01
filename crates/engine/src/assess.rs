//! Turns findings into assessments: how exposed each use is to quantum
//! attacks, how urgent a migration is, and what to move to.

use crate::finding::{Confidence, Finding, NistStatus, Purpose};
use crate::i18n::Lang;
use crate::knowledge::{Algorithm, Attack, KnowledgeBase};
use crate::mosca::Mosca;
use serde::{Deserialize, Serialize};

/// How soon a finding should be addressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Urgency {
    /// Acceptable to NIST with no scheduled deprecation.
    None,
    Low,
    Medium,
    High,
}

/// A post-quantum (or stronger) algorithm that can replace the one found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    pub id: String,
    pub name: String,
    pub implementations: Vec<String>,
    /// The purposes of the algorithm found that this one can take over. Empty
    /// in scans saved before this was recorded.
    #[serde(default)]
    pub purposes: Vec<Purpose>,
    /// Those of `purposes` that it only takes over together with a symmetric
    /// cipher.
    #[serde(default)]
    pub with_cipher: Vec<Purpose>,
}

/// Recommendations to show together, because they are for the same purpose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacements<'a> {
    pub purpose: Purpose,
    /// Whether `purpose` is the one of the finding, and not another that the
    /// algorithm found can have.
    pub fits: bool,
    pub options: Vec<&'a Recommendation>,
}

/// Matches every purpose with the `recommendations` that serve it: first
/// `purpose`, then each of the others. One that serves several purposes is
/// listed under each.
pub fn group_by_purpose(
    recommendations: &[Recommendation],
    purpose: Purpose,
) -> Vec<Replacements<'_>> {
    if recommendations.is_empty() {
        return vec![];
    }
    // With nothing to choose between, the purpose does not matter.
    let first = &recommendations[0].purposes;
    if recommendations.iter().all(|r| r.purposes == *first) {
        return vec![Replacements {
            purpose,
            fits: true,
            options: recommendations.iter().collect(),
        }];
    }
    let mut purposes: Vec<Purpose> = Vec::new();
    for served in recommendations.iter().flat_map(|r| &r.purposes) {
        if !purposes.contains(served) {
            purposes.push(*served);
        }
    }
    purposes.sort_by_key(|served| *served != purpose);
    purposes
        .into_iter()
        .map(|served| Replacements {
            purpose: served,
            fits: served == purpose,
            options: recommendations
                .iter()
                .filter(|r| r.purposes.contains(&served))
                .collect(),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub finding: Finding,
    pub algorithm_name: String,
    pub nist_status: NistStatus,
    pub attack: Attack,
    pub urgency: Urgency,
    /// Mosca's `x + y - z` in years for an algorithm that NIST IR 8547
    /// disallows; positive means the migration is already late. `None` when
    /// the algorithm has no `disallow_after` date.
    #[serde(default)]
    pub margin_years: Option<i32>,
    /// Why the use is (or is not) a problem.
    pub explanation: String,
    pub recommendations: Vec<Recommendation>,
    /// Practical guidance for the migration.
    pub advice: Vec<String>,
}

impl Assessment {
    /// The recommendations for each purpose, the one of the finding first.
    pub fn replacements(&self) -> Vec<Replacements<'_>> {
        group_by_purpose(&self.recommendations, self.finding.purpose)
    }
}

/// Assesses `finding` against `knowledge`, writing the advice in `lang`, with
/// the default [`Mosca`] years. Returns `None` when the algorithm is not in the
/// knowledge base.
pub fn assess(finding: &Finding, knowledge: &KnowledgeBase, lang: Lang) -> Option<Assessment> {
    assess_with(finding, knowledge, lang, &Mosca::default())
}

/// Like [`assess`], with the urgency decided by `mosca`.
pub fn assess_with(
    finding: &Finding,
    knowledge: &KnowledgeBase,
    lang: Lang,
    mosca: &Mosca,
) -> Option<Assessment> {
    let algorithm = knowledge.get(&finding.algorithm)?;
    let today = crate::mosca::today();
    let weighed = weighed_purpose(finding, mosca);
    let mut urgency = mosca.urgency(
        algorithm.nist_status,
        algorithm.deprecate_after,
        algorithm.disallow_after,
        weighed,
        today,
    );
    let margin_years = mosca.margin_for(weighed, algorithm.disallow_after, today);
    // A package in a manifest can do this; it does not say the code does. The
    // unknown purpose is not read as the worst case there: what is declared
    // is at most medium, and what only a lockfile lists, as a dependency of a
    // dependency, is at most low.
    if crate::modules::javascript::manifest::is_manifest(&finding.file) {
        let cap = if finding.confidence == Confidence::Low {
            Urgency::Low
        } else {
            Urgency::Medium
        };
        urgency = urgency.min(cap);
    }

    let mut explanation = algorithm.rationale(lang).to_string();
    if let Some(context) = purpose_context(&algorithm.attack, urgency, finding.purpose, lang) {
        explanation.push(' ');
        explanation.push_str(context);
    }

    let recommendations = recommendations(finding, algorithm, knowledge);

    let mut advice = Vec::new();
    if urgency != Urgency::None {
        advice.extend(migration_advice(&algorithm.attack, finding.purpose, lang));
        let notes = algorithm.notes(lang);
        if !notes.is_empty() {
            advice.push(notes.to_string());
        }
    }
    if let Some(bits) = small_classical_key(&finding.algorithm, finding.key_size) {
        advice.push(crate::i18n::fill(
            lang.t().advice_small_key,
            &[("bits", &bits)],
        ));
    }
    if finding.purpose == Purpose::Unknown && algorithm.attack == Attack::Shor {
        advice.push(lang.t().advice_unknown_purpose.to_string());
    } else if recommendations
        .iter()
        .any(|option| !option.purposes.contains(&finding.purpose))
    {
        advice.push(lang.t().advice_uncertain_purpose.to_string());
    }

    Some(Assessment {
        finding: finding.clone(),
        algorithm_name: algorithm.name.clone(),
        nist_status: algorithm.nist_status,
        attack: algorithm.attack.clone(),
        urgency,
        margin_years,
        explanation,
        recommendations,
        advice,
    })
}

/// The purpose whose years decide the urgency. Only a purpose of high
/// confidence may make a finding less urgent than an unknown purpose would; a
/// less certain one can only make it more urgent.
fn weighed_purpose(finding: &Finding, mosca: &Mosca) -> Purpose {
    let lowers = mosca.shelf_life(finding.purpose) < mosca.shelf_life(Purpose::Unknown);
    if lowers && !finding.purpose_is_certain() {
        Purpose::Unknown
    } else {
        finding.purpose
    }
}

/// Assesses every finding, dropping those whose algorithm is unknown.
pub fn assess_all(findings: &[Finding], knowledge: &KnowledgeBase, lang: Lang) -> Vec<Assessment> {
    assess_all_with(findings, knowledge, lang, &Mosca::default())
}

/// Like [`assess_all`], with the urgency decided by `mosca`.
pub fn assess_all_with(
    findings: &[Finding],
    knowledge: &KnowledgeBase,
    lang: Lang,
    mosca: &Mosca,
) -> Vec<Assessment> {
    findings
        .iter()
        .filter_map(|finding| assess_with(finding, knowledge, lang, mosca))
        .collect()
}

/// Writes the explanations and the advice of finished assessments again in
/// `lang`, without looking at the code. Everything else stays as it was, so a
/// saved analysis can change language instantly instead of being scanned again.
pub fn relocalize(
    assessments: Vec<Assessment>,
    knowledge: &KnowledgeBase,
    lang: Lang,
) -> Vec<Assessment> {
    assessments
        .into_iter()
        .map(|old| match assess(&old.finding, knowledge, lang) {
            // The urgency was decided with the years of the original run.
            Some(new) => Assessment {
                urgency: old.urgency,
                margin_years: old.margin_years,
                ..new
            },
            None => old,
        })
        .collect()
}

/// The key size, when it is already too short against classical attacks:
/// under 2048 bits for RSA, DSA and finite-field Diffie-Hellman.
fn small_classical_key(algorithm: &str, key_size: Option<u32>) -> Option<u32> {
    let bits = key_size?;
    (matches!(algorithm, "rsa" | "dsa" | "dh") && bits < 2048).then_some(bits)
}

fn purpose_context(
    attack: &Attack,
    urgency: Urgency,
    purpose: Purpose,
    lang: Lang,
) -> Option<&'static str> {
    let t = lang.t();
    // A symmetric cipher or hash that still needs some attention.
    let weak = matches!(attack, Attack::Grover | Attack::Classical) && urgency != Urgency::None;
    match (attack, purpose) {
        (Attack::Shor, Purpose::KeyExchange | Purpose::Encryption) => Some(t.ctx_harvest),
        (Attack::Shor, Purpose::Signature) => Some(t.ctx_forge),
        (_, Purpose::Mac) if weak => Some(t.ctx_mac),
        (_, Purpose::KeyDerivation) if weak => Some(t.ctx_kdf),
        _ => None,
    }
}

/// What can replace the algorithm of the finding. Only a purpose that the code
/// states leaves out the alternatives that do not fit it: an inferred one may
/// be wrong, so it only puts the ones that fit first.
fn recommendations(
    finding: &Finding,
    algorithm: &Algorithm,
    knowledge: &KnowledgeBase,
) -> Vec<Recommendation> {
    let (mut fitting, others): (Vec<_>, Vec<_>) = alternatives(algorithm, knowledge)
        .into_iter()
        .partition(|option| option.purposes.contains(&finding.purpose));
    if fitting.is_empty() || !finding.purpose_is_certain() {
        fitting.extend(others);
    }
    fitting
}

/// Every alternative to `algorithm`, whatever it is used for.
pub(crate) fn alternatives(
    algorithm: &Algorithm,
    knowledge: &KnowledgeBase,
) -> Vec<Recommendation> {
    algorithm
        .pqc_alternatives
        .iter()
        .filter_map(|id| knowledge.get(id))
        .map(|alternative| {
            let mut purposes = algorithm.purposes.clone();
            purposes.retain(|purpose| alternative.covers(*purpose));
            let mut with_cipher = alternative.with_cipher.clone();
            with_cipher.retain(|purpose| purposes.contains(purpose));
            Recommendation {
                id: alternative.id.clone(),
                name: alternative.name.clone(),
                implementations: alternative.implementations.clone(),
                purposes,
                with_cipher,
            }
        })
        .collect()
}

fn migration_advice(attack: &Attack, purpose: Purpose, lang: Lang) -> Vec<String> {
    let t = lang.t();
    match (attack, purpose) {
        (Attack::Shor, Purpose::KeyExchange | Purpose::Encryption) => {
            vec![t.advice_hybrid.to_string()]
        }
        (Attack::Shor, Purpose::Signature) => vec![t.advice_signatures.to_string()],
        (Attack::Grover | Attack::Classical, _) => vec![t.advice_symmetric.to_string()],
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Confidence;
    use std::path::PathBuf;

    fn finding(algorithm: &str, purpose: Purpose) -> Finding {
        Finding {
            file: PathBuf::from("a.js"),
            line: 1,
            column: 1,
            snippet: String::new(),
            library: "test".into(),
            algorithm: algorithm.into(),
            purpose,
            purpose_confidence: purpose.stated_confidence(),
            key_size: None,
            confidence: Confidence::High,
        }
    }

    /// Mosca's `z` for the ECDSA entry today: the years left until its
    /// 2035-12-31 disallowance.
    fn ecdsa_z() -> i32 {
        let deadline = KnowledgeBase::embedded()
            .get("ecdsa")
            .unwrap()
            .disallow_after
            .unwrap();
        crate::mosca::years_until(deadline, crate::mosca::today())
    }

    /// The urgency Mosca's inequality gives a `margin` with the default window.
    fn by_margin(margin: i32) -> Urgency {
        let window = Mosca::default().window_years as i32;
        if margin > 0 {
            Urgency::High
        } else if margin > -window {
            Urgency::Medium
        } else {
            Urgency::Low
        }
    }

    fn assess_one(algorithm: &str, purpose: Purpose) -> Assessment {
        assess(
            &finding(algorithm, purpose),
            KnowledgeBase::embedded(),
            Lang::En,
        )
        .unwrap()
    }

    #[test]
    fn a_saved_analysis_changes_language_without_a_scan() {
        let kb = KnowledgeBase::embedded();
        let in_english = vec![
            assess_one("rsa", Purpose::KeyExchange),
            assess_one("md5", Purpose::Hash),
        ];
        let in_portuguese = relocalize(in_english.clone(), kb, Lang::PtBr);
        let expected: Vec<_> = in_english
            .iter()
            .map(|a| assess(&a.finding, kb, Lang::PtBr).unwrap())
            .collect();
        assert_eq!(in_portuguese, expected);
        assert_ne!(in_portuguese[0].explanation, in_english[0].explanation);
        // And back again.
        assert_eq!(relocalize(in_portuguese, kb, Lang::En), in_english);
    }

    fn ids(assessment: &Assessment) -> Vec<&str> {
        assessment
            .recommendations
            .iter()
            .map(|r| r.id.as_str())
            .collect()
    }

    #[test]
    fn key_exchange_is_urgent_and_recommends_ml_kem_hybrid() {
        let a = assess_one("ecdh", Purpose::KeyExchange);
        assert_eq!(a.nist_status, NistStatus::Acceptable);
        assert_eq!(a.urgency, Urgency::High);
        assert_eq!(ids(&a), ["ml-kem"]);
        assert!(a.explanation.contains("harvest now, decrypt later"));
        assert!(a.advice.iter().any(|text| text.contains("hybrid")));
    }

    #[test]
    fn signatures_are_urgent_and_recommend_signature_schemes() {
        // x + y = 3 + 5 against at most nine years left until the 2035
        // disallowance: within the window now, late from 2028 on.
        let a = assess_one("ecdsa", Purpose::Signature);
        assert_eq!(a.urgency, by_margin(3 + 5 - ecdsa_z()).max(Urgency::Low));
        assert!(a.urgency >= Urgency::Medium);
        assert_eq!(ids(&a), ["ml-dsa", "slh-dsa"]);
        assert!(a.explanation.contains("forge signatures"));
    }

    #[test]
    fn rsa_recommendation_depends_on_purpose() {
        // ML-KEM is a KEM: with a symmetric cipher, it replaces RSA encryption.
        assert_eq!(ids(&assess_one("rsa", Purpose::Encryption)), ["ml-kem"]);
        assert_eq!(ids(&assess_one("rsa", Purpose::KeyExchange)), ["ml-kem"]);
        assert_eq!(
            ids(&assess_one("rsa", Purpose::Signature)),
            ["ml-dsa", "slh-dsa"]
        );
    }

    #[test]
    fn only_encryption_needs_a_cipher_next_to_ml_kem() {
        let with_cipher = |algorithm: &str| {
            let a = assess_one(algorithm, Purpose::Unknown);
            a.recommendations
                .into_iter()
                .map(|option| (option.id, option.with_cipher))
                .collect::<Vec<_>>()
        };
        let row = |id: &str, purposes: &[Purpose]| (id.to_string(), purposes.to_vec());
        assert_eq!(
            with_cipher("rsa"),
            [
                row("ml-kem", &[Purpose::Encryption]),
                row("ml-dsa", &[]),
                row("slh-dsa", &[]),
            ]
        );
        // An ECDH key is never used to encrypt, so the cipher does not come up.
        assert_eq!(with_cipher("ecdh"), [row("ml-kem", &[])]);
    }

    #[test]
    fn ec_key_recommendation_depends_on_purpose() {
        assert_eq!(ids(&assess_one("ec", Purpose::KeyExchange)), ["ml-kem"]);
        assert_eq!(
            ids(&assess_one("ec", Purpose::Signature)),
            ["ml-dsa", "slh-dsa"]
        );
        assert_eq!(
            ids(&assess_one("ec", Purpose::Unknown)),
            ["ml-kem", "ml-dsa", "slh-dsa"]
        );
    }

    /// The replacements as `(purpose, ids)`, with no purpose for the ones that
    /// fit the finding.
    fn groups(assessment: &Assessment) -> Vec<(Option<Purpose>, Vec<&str>)> {
        assessment
            .replacements()
            .into_iter()
            .map(|group| {
                let ids = group.options.iter().map(|r| r.id.as_str()).collect();
                ((!group.fits).then_some(group.purpose), ids)
            })
            .collect()
    }

    #[test]
    fn only_a_stated_purpose_leaves_alternatives_out() {
        use Purpose::{Encryption, KeyExchange, Signature};
        const KEM: &[&str] = &["ml-kem"];
        const SIGN: &[&str] = &["ml-dsa", "slh-dsa"];
        let serving = |purpose| if purpose == Signature { SIGN } else { KEM };
        for (algorithm, purpose, other_purposes) in [
            ("rsa", Signature, vec![KeyExchange, Encryption]),
            ("rsa", Encryption, vec![KeyExchange, Signature]),
            ("ec", Signature, vec![KeyExchange]),
            ("ec", KeyExchange, vec![Signature]),
        ] {
            let fitting = serving(purpose);
            let others = if fitting == SIGN { KEM } else { SIGN };
            let mut finding = finding(algorithm, purpose);
            let kb = KnowledgeBase::embedded();
            let stated = assess(&finding, kb, Lang::En).unwrap();
            assert_eq!(groups(&stated), [(None, fitting.to_vec())]);
            assert!(
                !stated
                    .advice
                    .iter()
                    .any(|text| text.contains("not certain"))
            );

            // `None` is a purpose saved before its confidence was recorded.
            for confidence in [Some(Confidence::Medium), Some(Confidence::Low), None] {
                finding.purpose_confidence = confidence;
                let a = assess(&finding, kb, Lang::En).unwrap();
                let mut expected = vec![(None, fitting.to_vec())];
                // Each of the other purposes gets what serves that purpose.
                for other in &other_purposes {
                    expected.push((Some(*other), serving(*other).to_vec()));
                }
                assert_eq!(
                    groups(&a),
                    expected,
                    "{algorithm} {purpose:?} {confidence:?}"
                );
                assert_eq!(ids(&a), [fitting, others].concat());
                assert!(a.advice.iter().any(|text| text.contains("not certain")));
            }
        }
    }

    #[test]
    fn an_unknown_purpose_matches_each_purpose_with_its_alternatives() {
        use Purpose::{Encryption, KeyExchange, Signature};
        assert_eq!(
            groups(&assess_one("rsa", Purpose::Unknown)),
            [
                (Some(KeyExchange), vec!["ml-kem"]),
                (Some(Encryption), vec!["ml-kem"]),
                (Some(Signature), vec!["ml-dsa", "slh-dsa"]),
            ]
        );
    }

    #[test]
    fn alternatives_for_the_same_purposes_are_not_told_apart() {
        // The purpose does not change what replaces MD5 or ECDSA.
        let mut ecdsa = finding("ecdsa", Purpose::Signature);
        ecdsa.purpose_confidence = Some(Confidence::Medium);
        let ecdsa = assess(&ecdsa, KnowledgeBase::embedded(), Lang::En).unwrap();
        assert_eq!(groups(&ecdsa), [(None, vec!["ml-dsa", "slh-dsa"])]);
        assert!(!ecdsa.advice.iter().any(|text| text.contains("not certain")));
        assert_eq!(
            groups(&assess_one("md5", Purpose::Unknown)),
            [(None, vec!["sha2-256", "sha3"])]
        );
        assert!(groups(&assess_one("aes-256", Purpose::Encryption)).is_empty());
    }

    #[test]
    fn a_scan_saved_without_the_purposes_of_the_alternatives_still_loads() {
        let mut json = serde_json::to_value(assess_one("rsa", Purpose::Unknown)).unwrap();
        assert_eq!(
            json["recommendations"][0]["purposes"],
            serde_json::json!(["key_exchange", "encryption"])
        );
        for option in json["recommendations"].as_array_mut().unwrap() {
            let option = option.as_object_mut().unwrap();
            option.remove("purposes");
            option.remove("with_cipher");
        }
        let old: Assessment = serde_json::from_value(json).unwrap();
        // Shown as one plain list, as it was then.
        assert_eq!(groups(&old), [(None, vec!["ml-kem", "ml-dsa", "slh-dsa"])]);
    }

    #[test]
    fn unknown_purpose_lists_every_alternative_and_asks_for_review() {
        let a = assess_one("rsa", Purpose::Unknown);
        assert_eq!(a.urgency, Urgency::High);
        assert_eq!(ids(&a), ["ml-kem", "ml-dsa", "slh-dsa"]);
        assert!(
            a.advice
                .iter()
                .any(|text| text.contains("could not be determined"))
        );
    }

    #[test]
    fn only_a_purpose_of_high_confidence_lowers_the_urgency() {
        let kb = KnowledgeBase::embedded();
        for algorithm in ["rsa", "ec"] {
            let unknown = assess_one(algorithm, Purpose::Unknown);
            let mut signature = finding(algorithm, Purpose::Signature);

            let stated = assess(&signature, kb, Lang::En).unwrap();
            assert_eq!(stated.margin_years, Some(3 + 5 - ecdsa_z()));
            assert!(stated.margin_years < unknown.margin_years);

            // `None` is a purpose saved before its confidence was recorded.
            for confidence in [Some(Confidence::Medium), Some(Confidence::Low), None] {
                signature.purpose_confidence = confidence;
                let a = assess(&signature, kb, Lang::En).unwrap();
                assert_eq!(a.urgency, unknown.urgency, "{algorithm} {confidence:?}");
                assert_eq!(a.margin_years, unknown.margin_years);
                assert_eq!(a.finding.purpose, Purpose::Signature);
            }
        }
    }

    #[test]
    fn an_uncertain_purpose_can_still_raise_the_urgency() {
        let long_lived = Mosca {
            confidentiality_years: 0,
            authenticity_years: 20,
            ..Mosca::default()
        };
        let mut signature = finding("rsa", Purpose::Signature);
        signature.purpose_confidence = Some(Confidence::Low);
        let a = assess_with(&signature, KnowledgeBase::embedded(), Lang::En, &long_lived).unwrap();
        assert_eq!(a.margin_years, Some(20 + 5 - ecdsa_z()));
        assert_eq!(a.urgency, Urgency::High);
    }

    #[test]
    fn the_nist_status_decides_symmetric_and_hash_urgency() {
        let a = assess_one("aes-128", Purpose::Encryption);
        assert_eq!(a.nist_status, NistStatus::Acceptable);
        assert_eq!(a.urgency, Urgency::None);
        assert!(ids(&a).is_empty());

        let md5 = assess_one("md5", Purpose::Hash);
        assert_eq!(md5.nist_status, NistStatus::NotApproved);
        assert_eq!(md5.urgency, Urgency::High);
        assert_eq!(ids(&md5), ["sha2-256", "sha3"]);

        let des = assess_one("3des", Purpose::Encryption);
        assert_eq!(des.urgency, Urgency::High);
        let sha1 = assess_one("sha1", Purpose::Hash);
        assert_eq!(sha1.urgency, Urgency::Low);
        let dsa = assess_one("dsa", Purpose::Signature);
        assert_eq!(dsa.urgency, Urgency::Medium);
    }

    #[test]
    fn safe_algorithms_need_nothing() {
        for (algorithm, purpose) in [
            ("aes-256", Purpose::Encryption),
            ("sha2-256", Purpose::Hash),
            ("ml-kem", Purpose::KeyExchange),
        ] {
            let a = assess_one(algorithm, purpose);
            assert_eq!(a.urgency, Urgency::None, "{algorithm}");
            assert!(a.recommendations.is_empty(), "{algorithm}");
            assert!(a.advice.is_empty(), "{algorithm}");
        }
    }

    #[test]
    fn unknown_algorithms_are_dropped() {
        let findings = vec![
            finding("rot13", Purpose::Unknown),
            finding("rsa", Purpose::Signature),
        ];
        let assessments = assess_all(&findings, KnowledgeBase::embedded(), Lang::En);
        assert_eq!(assessments.len(), 1);
        assert_eq!(assessments[0].finding.algorithm, "rsa");
    }

    #[test]
    fn the_years_of_mosca_decide_the_urgency_and_the_margin() {
        let kb = KnowledgeBase::embedded();
        let signature = finding("ecdsa", Purpose::Signature);
        // z is the years from today until the 2035-12-31 disallowance.
        let z = ecdsa_z();
        let default = assess_with(&signature, kb, Lang::En, &Mosca::default()).unwrap();
        assert_eq!(default.margin_years, Some(3 + 5 - z));
        assert_eq!(default.urgency, by_margin(3 + 5 - z).max(Urgency::Low));

        let quick = Mosca {
            authenticity_years: 0,
            migration_years: 2,
            ..Mosca::default()
        };
        let on_time = assess_with(&signature, kb, Lang::En, &quick).unwrap();
        assert_eq!(on_time.margin_years, Some(2 - z));
        assert_eq!(on_time.urgency, by_margin(2 - z).max(Urgency::Low));

        let long_lived = Mosca {
            authenticity_years: 20,
            ..Mosca::default()
        };
        let late = assess_with(&signature, kb, Lang::En, &long_lived).unwrap();
        assert_eq!(late.margin_years, Some(20 + 5 - z));
        assert_eq!(late.urgency, Urgency::High);

        // Only what NIST IR 8547 disallows has a margin.
        let grover = assess_one("aes-128", Purpose::Encryption);
        let safe = assess_one("ml-kem", Purpose::KeyExchange);
        assert_eq!(grover.margin_years, None);
        assert_eq!(safe.margin_years, None);
    }

    #[test]
    fn relocalizing_keeps_the_urgency_of_the_original_years() {
        let kb = KnowledgeBase::embedded();
        let long_lived = Mosca {
            authenticity_years: 20,
            ..Mosca::default()
        };
        let late = assess_with(
            &finding("ecdsa", Purpose::Signature),
            kb,
            Lang::En,
            &long_lived,
        )
        .unwrap();
        let moved = relocalize(vec![late], kb, Lang::PtBr);
        assert_eq!(moved[0].urgency, Urgency::High);
        assert_eq!(moved[0].margin_years, Some(20 + 5 - ecdsa_z()));
    }

    #[test]
    fn urgency_orders_from_none_to_high() {
        assert!(Urgency::None < Urgency::Low);
        assert!(Urgency::Low < Urgency::Medium);
        assert!(Urgency::Medium < Urgency::High);
    }

    #[test]
    fn advice_is_written_in_the_requested_language() {
        let finding = finding("ecdh", Purpose::KeyExchange);
        let portuguese = assess(&finding, KnowledgeBase::embedded(), Lang::PtBr).unwrap();
        assert!(
            portuguese
                .explanation
                .contains("colher agora, decifrar depois")
        );
        assert!(
            portuguese
                .advice
                .iter()
                .any(|text| text.contains("esquema híbrido"))
        );
        // Same decision whatever the language.
        let english = assess(&finding, KnowledgeBase::embedded(), Lang::En).unwrap();
        assert_eq!(portuguese.urgency, english.urgency);
        assert_eq!(portuguese.recommendations, english.recommendations);

        let unknown = assess(
            &super::tests::finding("rsa", Purpose::Unknown),
            KnowledgeBase::embedded(),
            Lang::PtBr,
        )
        .unwrap();
        assert!(
            unknown
                .advice
                .iter()
                .any(|text| text.contains("Não foi possível determinar"))
        );
    }
}

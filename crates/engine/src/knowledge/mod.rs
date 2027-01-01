//! Static knowledge about cryptographic algorithms: how quantum attacks affect
//! them and which post-quantum algorithms can replace them.

use crate::finding::{NistStatus, Purpose};
use crate::i18n::Lang;
pub use chrono::NaiveDate as Date;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

const EMBEDDED: &str = include_str!("algorithms.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    PublicKey,
    Symmetric,
    Hash,
    Pqc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attack {
    Shor,
    Grover,
    /// Weak for reasons that do not involve a quantum computer: practical
    /// classical attacks, or a key or output that is too short.
    Classical,
    None,
}

/// One algorithm and its quantum exposure.
#[derive(Debug, Clone, Deserialize)]
pub struct Algorithm {
    pub id: String,
    pub name: String,
    pub family: Family,
    pub attack: Attack,
    pub nist_status: NistStatus,
    /// What the algorithm can be used for. The purpose of a key is inferred
    /// only among these.
    pub purposes: Vec<Purpose>,
    /// Purposes it covers only together with a symmetric cipher, as a key
    /// encapsulation mechanism does for encryption.
    #[serde(default)]
    pub with_cipher: Vec<Purpose>,
    /// For an entry that is a kind of key and not an algorithm (`ec`): ids of
    /// the algorithms that use it.
    #[serde(default)]
    pub key_for: Vec<String>,
    /// Ids of algorithms that can replace this one.
    pub pqc_alternatives: Vec<String>,
    pub rationale: String,
    pub notes: String,
    /// Portuguese version of `rationale`.
    #[serde(default)]
    pub rationale_pt: String,
    /// Portuguese version of `notes`.
    #[serde(default)]
    pub notes_pt: String,
    pub references: Vec<String>,
    /// Libraries or platforms that implement this algorithm (post-quantum entries only).
    #[serde(default)]
    pub implementations: Vec<String>,
    /// Date after which NIST IR 8547 deprecates the algorithm.
    #[serde(default, deserialize_with = "date")]
    pub deprecate_after: Option<Date>,
    /// Date after which NIST IR 8547 disallows the algorithm.
    #[serde(default, deserialize_with = "date")]
    pub disallow_after: Option<Date>,
}

/// A TOML local date (`YYYY-MM-DD`), with no time or offset.
fn date<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Date>, D::Error> {
    let datetime = toml::value::Datetime::deserialize(deserializer)?;
    let text = datetime.to_string();
    text.parse().map(Some).map_err(|_| {
        serde::de::Error::custom(format!("expected a date (YYYY-MM-DD), found `{text}`"))
    })
}

impl Algorithm {
    /// Why the algorithm is (or is not) exposed, in `lang`.
    pub fn rationale(&self, lang: Lang) -> &str {
        match lang {
            Lang::PtBr if !self.rationale_pt.is_empty() => &self.rationale_pt,
            _ => &self.rationale,
        }
    }

    /// Practical notes about the algorithm, in `lang`.
    pub fn notes(&self, lang: Lang) -> &str {
        match lang {
            Lang::PtBr if !self.notes_pt.is_empty() => &self.notes_pt,
            _ => &self.notes,
        }
    }

    /// Whether this algorithm can be used for `purpose`, by itself or together
    /// with a symmetric cipher.
    pub fn covers(&self, purpose: Purpose) -> bool {
        self.purposes.contains(&purpose) || self.with_cipher.contains(&purpose)
    }
}

#[derive(Debug, Deserialize)]
pub struct KnowledgeBase {
    /// Revision of the data, as `YYYY-MM`.
    pub version: String,
    #[serde(rename = "algorithm")]
    algorithms: Vec<Algorithm>,
}

impl KnowledgeBase {
    /// The knowledge base bundled into the binary.
    pub fn embedded() -> &'static KnowledgeBase {
        static KB: OnceLock<KnowledgeBase> = OnceLock::new();
        KB.get_or_init(|| {
            let kb = Self::parse(EMBEDDED).expect("embedded knowledge base is invalid");
            kb.validate()
                .expect("embedded knowledge base is inconsistent");
            kb
        })
    }

    pub fn parse(source: &str) -> Result<KnowledgeBase, toml::de::Error> {
        toml::from_str(source)
    }

    pub fn get(&self, id: &str) -> Option<&Algorithm> {
        self.algorithms.iter().find(|algorithm| algorithm.id == id)
    }

    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }

    /// Checks that ids are unique, that every alternative points to an existing
    /// entry, that the alternatives of an entry cover all its purposes, and
    /// that a key has every purpose of the algorithms that use it.
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = HashSet::new();
        for algorithm in &self.algorithms {
            if !seen.insert(algorithm.id.as_str()) {
                return Err(format!("duplicate algorithm id `{}`", algorithm.id));
            }
        }
        for algorithm in &self.algorithms {
            let repeated = |purpose: &&Purpose| algorithm.purposes.contains(purpose);
            if let Some(purpose) = algorithm.with_cipher.iter().find(repeated) {
                return Err(format!(
                    "`{}` lists {purpose:?} both in `purposes` and in `with_cipher`",
                    algorithm.id
                ));
            }
            for alternative in &algorithm.pqc_alternatives {
                if !seen.contains(alternative.as_str()) {
                    return Err(format!(
                        "`{}` lists unknown alternative `{}`",
                        algorithm.id, alternative
                    ));
                }
            }
            let alternatives: Vec<_> = algorithm
                .pqc_alternatives
                .iter()
                .filter_map(|id| self.get(id))
                .collect();
            let uncovered = |purpose: &&Purpose| {
                !alternatives
                    .iter()
                    .any(|alternative| alternative.covers(**purpose))
            };
            // The reports list the alternatives by purpose, so one without any
            // would never be shown.
            let useless = |alternative: &&&Algorithm| {
                !algorithm
                    .purposes
                    .iter()
                    .any(|purpose| alternative.covers(*purpose))
            };
            if let Some(alternative) = alternatives.iter().find(useless) {
                return Err(format!(
                    "`{}` covers no purpose of `{}`",
                    alternative.id, algorithm.id
                ));
            }
            if !alternatives.is_empty()
                && let Some(purpose) = algorithm.purposes.iter().find(uncovered)
            {
                return Err(format!(
                    "no alternative of `{}` covers the purpose {purpose:?}",
                    algorithm.id
                ));
            }
            for id in &algorithm.key_for {
                let Some(user) = self.get(id) else {
                    return Err(format!("`{}` is a key for unknown `{id}`", algorithm.id));
                };
                let missing = |purpose: &&Purpose| !algorithm.purposes.contains(purpose);
                if let Some(purpose) = user.purposes.iter().find(missing) {
                    return Err(format!(
                        "`{}` is a key for `{id}` but does not list the purpose {purpose:?}",
                        algorithm.id
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_base_is_valid() {
        let kb = KnowledgeBase::embedded();
        assert!(kb.validate().is_ok());
        assert!(kb.algorithms().len() >= 20);
    }

    #[test]
    fn public_key_algorithms_are_broken_by_shor() {
        let kb = KnowledgeBase::embedded();
        for id in [
            "rsa", "dh", "ec", "ecdh", "x25519", "dsa", "ecdsa", "ed25519",
        ] {
            let algorithm = kb.get(id).unwrap_or_else(|| panic!("missing `{id}`"));
            assert_eq!(algorithm.attack, Attack::Shor, "{id}");
            assert!(!algorithm.pqc_alternatives.is_empty(), "{id}");
        }
    }

    #[test]
    fn nist_ir_8547_dates_are_read() {
        let kb = KnowledgeBase::embedded();
        for id in ["rsa", "dh", "ec", "ecdh", "ecdsa", "ed25519", "ed448"] {
            let algorithm = kb.get(id).unwrap();
            assert_eq!(algorithm.nist_status, NistStatus::Acceptable, "{id}");
            let deprecate = algorithm.deprecate_after.expect(id);
            let disallow = algorithm.disallow_after.expect(id);
            assert_eq!(deprecate, Date::from_ymd_opt(2030, 12, 31).unwrap());
            assert_eq!(disallow, Date::from_ymd_opt(2035, 12, 31).unwrap());
        }
        let aes = kb.get("aes-256").unwrap();
        assert!(aes.deprecate_after.is_none() && aes.disallow_after.is_none());
    }

    #[test]
    fn key_exchange_algorithms_recommend_ml_kem() {
        let kb = KnowledgeBase::embedded();
        for id in ["dh", "ecdh", "x25519"] {
            assert_eq!(kb.get(id).unwrap().pqc_alternatives, vec!["ml-kem"], "{id}");
        }
    }

    #[test]
    fn signature_algorithms_recommend_a_signature_scheme() {
        let kb = KnowledgeBase::embedded();
        for id in ["dsa", "ecdsa", "ed25519"] {
            let alternatives = &kb.get(id).unwrap().pqc_alternatives;
            assert!(alternatives.contains(&"ml-dsa".to_string()), "{id}");
        }
    }

    #[test]
    fn post_quantum_algorithms_are_safe_and_need_no_alternative() {
        let kb = KnowledgeBase::embedded();
        for id in ["ml-kem", "ml-dsa", "slh-dsa"] {
            let algorithm = kb.get(id).unwrap();
            assert_eq!(algorithm.family, Family::Pqc, "{id}");
            assert_eq!(algorithm.nist_status, NistStatus::Acceptable, "{id}");
            assert!(algorithm.pqc_alternatives.is_empty(), "{id}");
        }
    }

    #[test]
    fn every_description_is_translated() {
        for algorithm in KnowledgeBase::embedded().algorithms() {
            assert!(!algorithm.rationale_pt.is_empty(), "{}", algorithm.id);
            assert!(!algorithm.notes_pt.is_empty(), "{}", algorithm.id);
        }
    }

    #[test]
    fn validation_rejects_unknown_alternatives_and_duplicates() {
        let entry = |id: &str, alt: &str| {
            format!(
                r#"[[algorithm]]
id = "{id}"
name = "x"
family = "hash"
attack = "none"
nist_status = "acceptable"
purposes = ["hash"]
pqc_alternatives = [{alt}]
rationale = ""
notes = ""
references = []
"#
            )
        };
        let dangling = format!("version = \"t\"\n{}", entry("a", "\"missing\""));
        assert!(KnowledgeBase::parse(&dangling).unwrap().validate().is_err());

        let duplicated = format!("version = \"t\"\n{}{}", entry("a", ""), entry("a", ""));
        assert!(
            KnowledgeBase::parse(&duplicated)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn a_kem_covers_encryption_only_with_a_symmetric_cipher() {
        let kb = KnowledgeBase::embedded();
        let get = |id| kb.get(id).unwrap();
        assert_eq!(get("ml-kem").purposes, [Purpose::KeyExchange]);
        assert_eq!(get("ml-kem").with_cipher, [Purpose::Encryption]);
        assert!(get("ml-kem").covers(Purpose::KeyExchange));
        assert!(get("ml-kem").covers(Purpose::Encryption));
        assert!(!get("ml-kem").covers(Purpose::Signature));
        assert!(!get("ml-dsa").covers(Purpose::Encryption));
    }

    #[test]
    fn validation_matches_purposes_and_alternatives() {
        let entry = |id: &str, family: &str, purposes: &str, alternatives: &str| {
            format!(
                r#"[[algorithm]]
id = "{id}"
name = "x"
family = "{family}"
attack = "none"
nist_status = "acceptable"
purposes = [{purposes}]
pqc_alternatives = [{alternatives}]
rationale = ""
notes = ""
references = []
"#
            )
        };
        let kem = entry("kem", "pqc", "\"key_exchange\"", "");
        let kem_alone = format!(
            "version = \"t\"\n{kem}{}",
            entry("old", "public_key", "\"encryption\"", "\"kem\"")
        );
        let error = KnowledgeBase::parse(&kem_alone).unwrap().validate();
        assert_eq!(error.unwrap_err(), "`kem` covers no purpose of `old`");
        let kem = format!("{kem}with_cipher = [\"encryption\"]\n");
        let repeated = format!("version = \"t\"\n{kem}").replace("key_exchange", "encryption");
        let error = KnowledgeBase::parse(&repeated).unwrap().validate();
        assert!(error.unwrap_err().contains("both in"));
        let signer = entry("signer", "pqc", "\"signature\"", "");
        let hash = entry("digest", "hash", "\"hash\"", "");
        let validate = |alternatives: &str| {
            let old = entry(
                "old",
                "public_key",
                "\"encryption\", \"signature\"",
                alternatives,
            );
            KnowledgeBase::parse(&format!("version = \"t\"\n{kem}{signer}{hash}{old}"))
                .unwrap()
                .validate()
        };
        assert!(validate("\"kem\", \"signer\"").is_ok());
        assert!(validate("\"signer\"").unwrap_err().contains("Encryption"));
        assert!(validate("\"kem\"").unwrap_err().contains("Signature"));
        // And an alternative has to be for something.
        let error = validate("\"kem\", \"signer\", \"digest\"").unwrap_err();
        assert_eq!(error, "`digest` covers no purpose of `old`");
        // An entry that needs no replacement lists none.
        assert!(validate("").is_ok());
    }

    #[test]
    fn validation_rejects_a_key_that_does_not_match_its_algorithms() {
        let entry = |id: &str, purposes: &str, key_for: &str| {
            format!(
                r#"[[algorithm]]
id = "{id}"
name = "x"
family = "public_key"
attack = "shor"
nist_status = "acceptable"
purposes = [{purposes}]
key_for = [{key_for}]
pqc_alternatives = []
rationale = ""
notes = ""
references = []
"#
            )
        };
        let signer = entry("signer", "\"signature\"", "");
        let validate = |key: String| {
            KnowledgeBase::parse(&format!("version = \"t\"\n{signer}{key}"))
                .unwrap()
                .validate()
        };
        assert!(validate(entry("key", "\"signature\"", "\"signer\"")).is_ok());
        assert!(validate(entry("key", "\"encryption\"", "\"signer\"")).is_err());
        assert!(validate(entry("key", "\"signature\"", "\"missing\"")).is_err());
    }

    #[test]
    fn lookup_of_unknown_id_returns_none() {
        assert!(KnowledgeBase::embedded().get("rot13").is_none());
    }
}

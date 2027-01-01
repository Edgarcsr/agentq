use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// What a cryptographic operation is used for. The right post-quantum
/// replacement depends on it (e.g. ML-KEM for key exchange, ML-DSA for signatures).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    KeyExchange,
    Signature,
    Encryption,
    Hash,
    /// Keyed message authentication (HMAC). It does not rely on collision
    /// resistance, so a hash that is weak for digests can still be sound here.
    Mac,
    /// Deriving keys from passwords or other secrets (PBKDF2, HKDF).
    KeyDerivation,
    Unknown,
}

impl Purpose {
    pub fn label(self) -> &'static str {
        match self {
            Purpose::KeyExchange => "key exchange",
            Purpose::Signature => "signature",
            Purpose::Encryption => "encryption",
            Purpose::Hash => "hash",
            Purpose::Mac => "message authentication",
            Purpose::KeyDerivation => "key derivation",
            Purpose::Unknown => "unknown",
        }
    }

    /// How sure the analyzer is of a purpose that the call or the package
    /// itself states. An unknown purpose has no confidence.
    pub fn stated_confidence(self) -> Option<Confidence> {
        (self != Purpose::Unknown).then_some(Confidence::High)
    }
}

/// Approval status of an algorithm in the vocabulary of NIST SP 800-131A, as
/// of NIST IR 8547. It describes NIST policy, not cryptographic strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NistStatus {
    /// Approved for use today; it may have a scheduled deprecation.
    Acceptable,
    /// May be used, but with some security risk.
    Deprecated,
    /// Only to process already protected data (decrypt, verify).
    LegacyUse,
    /// No longer allowed to apply protection.
    Disallowed,
    /// Never approved, or not yet approved.
    NotApproved,
}

impl NistStatus {
    /// Every status, in the order reports list them.
    pub const ALL: [NistStatus; 5] = [
        NistStatus::Acceptable,
        NistStatus::Deprecated,
        NistStatus::LegacyUse,
        NistStatus::Disallowed,
        NistStatus::NotApproved,
    ];
}

/// How sure the analyzer is, ordered from least to most certain.
///
/// The variants describe a detection ([`Finding::confidence`]). A purpose has
/// its own confidence, explained in [`Finding::purpose_confidence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A dependency whose cryptography the project may never run: listed under
    /// `devDependencies` or `peerDependencies`, or found only in a lockfile (a
    /// dependency of a dependency).
    Low,
    /// A call to a known API whose algorithm is a guess (e.g. ECDSA or DSA for
    /// a DSS signature) or is missing from the knowledge base. Also a package
    /// listed under `dependencies` or `optionalDependencies`.
    Medium,
    /// Explicit call to a known cryptographic API.
    High,
}

/// One use of cryptography located in source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub file: PathBuf,
    /// 1-based line of the match.
    pub line: usize,
    /// 1-based column of the match.
    pub column: usize,
    /// Source text of the matched expression.
    pub snippet: String,
    /// Library or API that exposes the operation, e.g. `node:crypto`.
    pub library: String,
    /// Id of the algorithm in the knowledge base, e.g. `rsa`.
    pub algorithm: String,
    pub purpose: Purpose,
    /// How sure the analyzer is of `purpose`: `High` when the call or the
    /// package itself states it, `Medium` when a call that receives the key
    /// shows it, `Low` when it is a guess from the rest of the file. An
    /// algorithm with a single purpose gives it the certainty of `confidence`.
    /// `None` when the purpose is unknown, and in scans saved before this was
    /// recorded.
    #[serde(default)]
    pub purpose_confidence: Option<Confidence>,
    /// Key or modulus size in bits, when it can be read from the code.
    pub key_size: Option<u32>,
    /// How sure the analyzer is of the detection: that this is a real use of
    /// `algorithm`. Inferring the purpose does not change it.
    pub confidence: Confidence,
}

impl Finding {
    /// Whether the code itself states the purpose. Only then may the purpose
    /// make a finding less urgent, or leave an alternative out.
    pub fn purpose_is_certain(&self) -> bool {
        self.purpose_confidence == Some(Confidence::High)
    }

    /// The confidence of a purpose that was inferred. `None` when the code
    /// states the purpose, or when nothing shows it.
    pub fn inferred_purpose(&self) -> Option<Confidence> {
        self.purpose_confidence
            .filter(|confidence| *confidence < Confidence::High)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_is_ordered_from_low_to_high() {
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
    }

    #[test]
    fn enums_serialize_as_snake_case() {
        let json = serde_json::to_string(&Purpose::KeyExchange).unwrap();
        assert_eq!(json, "\"key_exchange\"");
    }

    fn rsa(purpose: Purpose, purpose_confidence: Option<Confidence>) -> Finding {
        Finding {
            file: PathBuf::from("a.js"),
            line: 1,
            column: 1,
            snippet: String::new(),
            library: "node:crypto".into(),
            algorithm: "rsa".into(),
            purpose,
            purpose_confidence,
            key_size: Some(2048),
            confidence: Confidence::High,
        }
    }

    #[test]
    fn a_stated_purpose_is_certain_and_an_unknown_one_has_no_confidence() {
        assert_eq!(
            Purpose::Signature.stated_confidence(),
            Some(Confidence::High)
        );
        assert_eq!(Purpose::Unknown.stated_confidence(), None);
    }

    #[test]
    fn only_an_uncertain_purpose_counts_as_inferred() {
        for (purpose, confidence, inferred) in [
            (Purpose::Unknown, None, None),
            (Purpose::Signature, Some(Confidence::High), None),
            (
                Purpose::Signature,
                Some(Confidence::Medium),
                Some(Confidence::Medium),
            ),
            (
                Purpose::Signature,
                Some(Confidence::Low),
                Some(Confidence::Low),
            ),
        ] {
            assert_eq!(rsa(purpose, confidence).inferred_purpose(), inferred);
        }
    }

    #[test]
    fn json_keeps_the_two_confidences_apart() {
        let unknown = serde_json::to_value(rsa(Purpose::Unknown, None)).unwrap();
        assert_eq!(unknown["confidence"], "high");
        // Present and empty, not left out.
        assert_eq!(
            unknown.get("purpose_confidence"),
            Some(&serde_json::Value::Null)
        );

        let inferred =
            serde_json::to_value(rsa(Purpose::Signature, Some(Confidence::Low))).unwrap();
        assert_eq!(inferred["confidence"], "high");
        assert_eq!(inferred["purpose_confidence"], "low");
    }
}

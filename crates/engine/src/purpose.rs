//! Infers what a key is used for when the call that creates it does not say.
//!
//! `generateKeyPair('rsa')` or `ec.generate_private_key(...)` create keys that
//! can sign, encrypt or agree on secrets, and the right post-quantum
//! replacement depends on which. The rest of the file usually tells. What each
//! key can be used for comes from the `purposes` of `algorithms.toml`.

use crate::finding::{Confidence, Finding, Purpose};
use crate::knowledge::{Algorithm, KnowledgeBase};

/// A call that shows what some key is used for: a finding with a known
/// purpose, or a call such as `crypto.sign` that names no algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub purpose: Purpose,
    /// Library of the call, as in [`Finding::library`].
    pub library: String,
    /// Algorithm of the finding the evidence comes from, if any.
    pub algorithm: Option<String>,
    /// Identifiers passed to the call, e.g. `privateKey` in `sign(null, data, privateKey)`.
    pub names: Vec<String>,
    /// Index of the finding this evidence comes from, if any.
    pub source: Option<usize>,
}

impl Evidence {
    /// Whether the evidence can be about `key`: it can have the purpose, and
    /// the call takes that kind of key.
    fn fits(&self, key: &Algorithm) -> bool {
        key.purposes.contains(&self.purpose)
            && match &self.algorithm {
                Some(algorithm) => key.id == *algorithm || key.key_for.contains(algorithm),
                // `crypto.diffieHellman` never takes an RSA key. What the
                // knowledge base lists for RSA is key transport.
                None => !(self.purpose == Purpose::KeyExchange && key.id == "rsa"),
            }
    }

    fn mentions(&self, names: &[String]) -> bool {
        self.names.iter().any(|name| names.contains(name))
    }
}

/// Resolves `Purpose::Unknown` findings of one file from the evidence in it.
///
/// `bound[i]` holds the variables that receive the key created by finding `i`
/// (`const { privateKey } = generateKeyPairSync('rsa')` binds `privateKey`).
///
/// 1. **By algorithm.** If the knowledge base allows a single purpose, that is
///    the one, and it is as certain as the algorithm: it gets the confidence
///    of the detection.
/// 2. **By variable.** Evidence whose call receives one of those variables
///    decides the purpose, whatever library the call belongs to.
/// 3. **By file.** Otherwise, evidence from the same library decides, unless
///    it is already explained by the variables of another key. This is a
///    weaker guess, kept for keys that are used without being named.
///
/// Evidence only decides when it points to exactly one purpose. Since it is an
/// inference, the purpose gets `Medium` confidence when decided by variable
/// and `Low` when decided by file. The algorithm and the confidence of the
/// detection stay as the rule set them.
pub fn infer_purposes(findings: &mut [Finding], bound: &[Vec<String>], evidence: &[Evidence]) {
    let names_of = |index: usize| bound.get(index).map(Vec::as_slice).unwrap_or(&[]);
    let knowledge = KnowledgeBase::embedded();

    let resolved: Vec<Option<(Purpose, Confidence)>> = findings
        .iter()
        .enumerate()
        .map(|(index, finding)| {
            if finding.purpose != Purpose::Unknown {
                return None;
            }
            let key = knowledge.get(&finding.algorithm)?;
            if let [only] = key.purposes.as_slice() {
                return Some((*only, finding.confidence));
            }
            let candidates: Vec<&Evidence> = evidence
                .iter()
                .filter(|e| e.source != Some(index) && e.fits(key))
                .collect();

            let by_variable: Vec<Purpose> = candidates
                .iter()
                .filter(|e| e.mentions(names_of(index)))
                .map(|e| e.purpose)
                .collect();
            let (purposes, confidence) = if !by_variable.is_empty() {
                (by_variable, Confidence::Medium)
            } else {
                // Evidence that names the variables of another key is about that key.
                let claimed = |e: &Evidence| {
                    (0..findings.len()).any(|other| other != index && e.mentions(names_of(other)))
                };
                let by_file = candidates
                    .iter()
                    .filter(|e| e.library == finding.library && !claimed(e))
                    .map(|e| e.purpose)
                    .collect();
                (by_file, Confidence::Low)
            };

            let mut distinct: Vec<Purpose> = Vec::new();
            for purpose in purposes {
                if !distinct.contains(&purpose) {
                    distinct.push(purpose);
                }
            }
            match distinct.as_slice() {
                [purpose] => Some((*purpose, confidence)),
                _ => None,
            }
        })
        .collect();

    for (finding, inferred) in findings.iter_mut().zip(resolved) {
        if let Some((purpose, confidence)) = inferred {
            finding.purpose = purpose;
            finding.purpose_confidence = Some(confidence);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// Evidence from every finding with a known purpose, plus `hints`, none
    /// of them naming a variable: what the analyzer sees in a file where keys
    /// are never bound to names.
    fn evidence_of(findings: &[Finding], hints: &[Purpose]) -> Vec<Evidence> {
        let from_findings = findings
            .iter()
            .enumerate()
            .filter(|(_, f)| f.purpose != Purpose::Unknown)
            .map(|(index, f)| Evidence {
                purpose: f.purpose,
                library: f.library.clone(),
                algorithm: Some(f.algorithm.clone()),
                names: vec![],
                source: Some(index),
            });
        let from_hints = hints.iter().map(|purpose| hint(*purpose, &[]));
        from_findings.chain(from_hints).collect()
    }

    fn hint(purpose: Purpose, names: &[&str]) -> Evidence {
        Evidence {
            purpose,
            library: "test".into(),
            algorithm: None,
            names: names.iter().map(|name| name.to_string()).collect(),
            source: None,
        }
    }

    fn infer(findings: &mut [Finding], hints: &[Purpose]) {
        let evidence = evidence_of(findings, hints);
        let bound = vec![vec![]; findings.len()];
        infer_purposes(findings, &bound, &evidence);
    }

    #[test]
    fn rsa_key_takes_the_purpose_of_a_sibling_finding() {
        let mut findings = vec![
            finding("rsa", Purpose::Unknown),
            finding("rsa", Purpose::Encryption),
        ];
        infer(&mut findings, &[]);
        assert_eq!(findings[0].purpose, Purpose::Encryption);
        // No variable links them, so the purpose is only a file-level guess.
        // The key itself is as certain as before.
        assert_eq!(findings[0].purpose_confidence, Some(Confidence::Low));
        assert_eq!(findings[0].confidence, Confidence::High);
        assert_eq!(findings[1].purpose_confidence, Some(Confidence::High));
    }

    #[test]
    fn rsa_key_takes_the_purpose_of_a_hint() {
        let mut findings = vec![finding("rsa", Purpose::Unknown)];
        infer(&mut findings, &[Purpose::Signature]);
        assert_eq!(findings[0].purpose, Purpose::Signature);
    }

    #[test]
    fn conflicting_evidence_leaves_the_purpose_unknown() {
        let mut findings = vec![
            finding("rsa", Purpose::Unknown),
            finding("rsa", Purpose::Encryption),
            finding("rsa", Purpose::Signature),
        ];
        infer(&mut findings, &[]);
        assert_eq!(findings[0].purpose, Purpose::Unknown);
        assert_eq!(findings[0].purpose_confidence, None);
        assert_eq!(findings[0].confidence, Confidence::High);
    }

    #[test]
    fn no_evidence_leaves_the_purpose_unknown() {
        for algorithm in ["rsa", "ec"] {
            let mut findings = vec![finding(algorithm, Purpose::Unknown)];
            infer(&mut findings, &[]);
            assert_eq!(findings[0].purpose, Purpose::Unknown, "{algorithm}");
            assert_eq!(findings[0].purpose_confidence, None, "{algorithm}");
        }
    }

    #[test]
    fn hints_that_do_not_fit_the_key_are_ignored() {
        let mut findings = vec![finding("rsa", Purpose::Unknown)];
        infer(&mut findings, &[Purpose::KeyExchange]);
        assert_eq!(findings[0].purpose, Purpose::Unknown);
    }

    #[test]
    fn an_ec_key_takes_its_purpose_from_ecdsa_and_ecdh_calls() {
        for (algorithm, purpose, inferred) in [
            ("ecdsa", Purpose::Signature, Purpose::Signature),
            ("ecdh", Purpose::KeyExchange, Purpose::KeyExchange),
            // An RSA signature says nothing about an EC key.
            ("rsa", Purpose::Signature, Purpose::Unknown),
        ] {
            let mut findings = vec![finding("ec", Purpose::Unknown), finding(algorithm, purpose)];
            infer(&mut findings, &[]);
            assert_eq!(findings[0].purpose, inferred, "{algorithm}");
            // Only the purpose is inferred, never the algorithm.
            assert_eq!(findings[0].algorithm, "ec");
        }
    }

    #[test]
    fn a_single_allowed_purpose_is_as_certain_as_the_detection() {
        for confidence in [Confidence::Low, Confidence::Medium, Confidence::High] {
            for (algorithm, purpose) in [
                ("ed25519", Purpose::Signature),
                ("x25519", Purpose::KeyExchange),
            ] {
                let mut findings = vec![finding(algorithm, Purpose::Unknown)];
                findings[0].confidence = confidence;
                infer(&mut findings, &[]);
                assert_eq!(findings[0].purpose, purpose);
                assert_eq!(findings[0].purpose_confidence, Some(confidence));
            }
        }
    }

    #[test]
    fn explicit_purposes_and_other_algorithms_are_untouched() {
        let mut findings = vec![
            finding("rsa", Purpose::Signature),
            finding("sha1", Purpose::Hash),
            finding("ed25519", Purpose::Signature),
        ];
        let before = findings.clone();
        infer(&mut findings, &[Purpose::Encryption]);
        assert_eq!(findings, before);
    }

    #[test]
    fn the_call_that_receives_the_key_variable_decides() {
        // Two RSA keys in one file: one signs, the other encrypts.
        let mut findings = vec![
            finding("rsa", Purpose::Unknown),
            finding("rsa", Purpose::Unknown),
        ];
        let bound = vec![vec!["signingKey".to_string()], vec!["sealKey".to_string()]];
        let evidence = vec![
            hint(Purpose::Signature, &["data", "signingKey"]),
            hint(Purpose::Encryption, &["sealKey", "secret"]),
        ];
        infer_purposes(&mut findings, &bound, &evidence);
        assert_eq!(findings[0].purpose, Purpose::Signature);
        assert_eq!(findings[1].purpose, Purpose::Encryption);
        assert_eq!(findings[0].purpose_confidence, Some(Confidence::Medium));
        assert_eq!(findings[0].confidence, Confidence::High);
    }

    #[test]
    fn inference_never_changes_the_confidence_of_the_detection() {
        for confidence in [Confidence::Low, Confidence::Medium, Confidence::High] {
            // Decided by variable, then guessed from the file.
            for names in [&["key"][..], &[]] {
                let mut findings = vec![finding("ec", Purpose::Unknown)];
                findings[0].confidence = confidence;
                let evidence = [hint(Purpose::KeyExchange, names)];
                infer_purposes(&mut findings, &[vec!["key".to_string()]], &evidence);
                assert_eq!(findings[0].purpose, Purpose::KeyExchange);
                assert_eq!(findings[0].confidence, confidence);
            }
        }
    }

    #[test]
    fn evidence_about_another_key_is_not_reused() {
        // The signature is explained by `signingKey`, so it says nothing
        // about the second key, which no call receives.
        let mut findings = vec![
            finding("rsa", Purpose::Unknown),
            finding("rsa", Purpose::Unknown),
        ];
        let bound = vec![vec!["signingKey".to_string()], vec!["other".to_string()]];
        let evidence = vec![hint(Purpose::Signature, &["signingKey"])];
        infer_purposes(&mut findings, &bound, &evidence);
        assert_eq!(findings[0].purpose, Purpose::Signature);
        assert_eq!(findings[1].purpose, Purpose::Unknown);
    }

    #[test]
    fn another_library_only_counts_through_the_variable() {
        let mut findings = vec![finding("rsa", Purpose::Unknown)];
        let mut jwt = hint(Purpose::Signature, &[]);
        jwt.library = "jsonwebtoken".into();
        jwt.algorithm = Some("rsa".into());
        infer_purposes(&mut findings, &[vec![]], std::slice::from_ref(&jwt));
        assert_eq!(findings[0].purpose, Purpose::Unknown);

        jwt.names = vec!["privateKey".into()];
        infer_purposes(&mut findings, &[vec!["privateKey".into()]], &[jwt]);
        assert_eq!(findings[0].purpose, Purpose::Signature);
    }
}

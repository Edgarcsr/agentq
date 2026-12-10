//! Urgency from Mosca's inequality: a migration is late when `x + y > z`,
//! where `x` is how long the data must stay secret (or the signature
//! trustworthy), `y` is how long the migration takes and `z` is how long until
//! a quantum computer can break the algorithm. All three are in years and
//! configurable; the defaults follow the NIST IR 8547 timeline.

use crate::assess::Urgency;
use crate::finding::{Purpose, QuantumRisk};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mosca {
    /// `x` for key exchange, encryption and unknown purposes: the data an
    /// attacker records today can be decrypted whenever the attack exists.
    pub confidentiality_years: u32,
    /// `x` for signatures, hashes, MACs and key derivation: a forgery only
    /// matters while the signature is still trusted.
    pub authenticity_years: u32,
    /// `y`: how long migrating this code and its peers takes.
    pub migration_years: u32,
    /// `z`: years until the algorithm can be broken. NIST IR 8547 disallows
    /// RSA and elliptic curves in 2035.
    pub quantum_years: u32,
    /// A margin that fell short by less than this many years is still medium.
    pub window_years: u32,
}

impl Default for Mosca {
    fn default() -> Mosca {
        Mosca {
            confidentiality_years: 10,
            authenticity_years: 3,
            migration_years: 5,
            quantum_years: 9,
            window_years: 3,
        }
    }
}

impl Mosca {
    /// `x`, the years the protection must last for `purpose`.
    pub fn shelf_life(&self, purpose: Purpose) -> u32 {
        match purpose {
            Purpose::KeyExchange | Purpose::Encryption | Purpose::Unknown => {
                self.confidentiality_years
            }
            Purpose::Signature | Purpose::Hash | Purpose::Mac | Purpose::KeyDerivation => {
                self.authenticity_years
            }
        }
    }

    /// `x + y - z`. Positive means the migration is already late.
    pub fn margin(&self, purpose: Purpose) -> i32 {
        let needed = i64::from(self.shelf_life(purpose)) + i64::from(self.migration_years);
        (needed - i64::from(self.quantum_years)) as i32
    }

    /// Algorithms that Shor breaks are high when the inequality holds, medium
    /// when it fails by less than the window, low beyond it. Grover only halves
    /// the security level, so it is never above low, and what is already safe
    /// needs nothing.
    pub fn urgency(&self, risk: QuantumRisk, purpose: Purpose) -> Urgency {
        match risk {
            QuantumRisk::Safe => Urgency::None,
            QuantumRisk::Weakened => Urgency::Low,
            QuantumRisk::Broken => {
                let margin = self.margin(purpose);
                if margin > 0 {
                    Urgency::High
                } else if margin > -(self.window_years as i32) {
                    Urgency::Medium
                } else {
                    Urgency::Low
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_keep_confidentiality_high_and_authenticity_medium() {
        let mosca = Mosca::default();
        assert_eq!(mosca.margin(Purpose::KeyExchange), 6);
        assert_eq!(mosca.margin(Purpose::Signature), -1);
        for purpose in [Purpose::KeyExchange, Purpose::Encryption, Purpose::Unknown] {
            assert_eq!(
                mosca.urgency(QuantumRisk::Broken, purpose),
                Urgency::High,
                "{purpose:?}"
            );
        }
        for purpose in [
            Purpose::Signature,
            Purpose::Hash,
            Purpose::Mac,
            Purpose::KeyDerivation,
        ] {
            assert_eq!(
                mosca.urgency(QuantumRisk::Broken, purpose),
                Urgency::Medium,
                "{purpose:?}"
            );
        }
    }

    #[test]
    fn urgency_follows_the_margin() {
        let mut mosca = Mosca {
            confidentiality_years: 1,
            migration_years: 1,
            quantum_years: 2,
            window_years: 3,
            ..Mosca::default()
        };
        // x + y = z is not yet late, but there is no slack left.
        assert_eq!(mosca.margin(Purpose::Encryption), 0);
        assert_eq!(
            mosca.urgency(QuantumRisk::Broken, Purpose::Encryption),
            Urgency::Medium
        );
        mosca.quantum_years = 1;
        assert_eq!(
            mosca.urgency(QuantumRisk::Broken, Purpose::Encryption),
            Urgency::High
        );
        // Four years of slack is outside the window of three.
        mosca.quantum_years = 6;
        assert_eq!(mosca.margin(Purpose::Encryption), -4);
        assert_eq!(
            mosca.urgency(QuantumRisk::Broken, Purpose::Encryption),
            Urgency::Low
        );
        mosca.quantum_years = 4;
        assert_eq!(mosca.margin(Purpose::Encryption), -2);
        assert_eq!(
            mosca.urgency(QuantumRisk::Broken, Purpose::Encryption),
            Urgency::Medium
        );
    }

    #[test]
    fn longer_shelf_life_makes_signatures_urgent() {
        let mosca = Mosca {
            authenticity_years: 20,
            ..Mosca::default()
        };
        assert_eq!(
            mosca.urgency(QuantumRisk::Broken, Purpose::Signature),
            Urgency::High
        );
    }

    #[test]
    fn grover_is_low_and_safe_is_none_whatever_the_years() {
        let mosca = Mosca {
            confidentiality_years: 50,
            ..Mosca::default()
        };
        assert_eq!(
            mosca.urgency(QuantumRisk::Weakened, Purpose::Encryption),
            Urgency::Low
        );
        assert_eq!(
            mosca.urgency(QuantumRisk::Safe, Purpose::Encryption),
            Urgency::None
        );
    }

    #[test]
    fn a_partial_config_keeps_the_other_defaults() {
        let mosca: Mosca = toml::from_str("migration_years = 8").unwrap();
        assert_eq!(mosca.migration_years, 8);
        assert_eq!(mosca.quantum_years, Mosca::default().quantum_years);
    }
}

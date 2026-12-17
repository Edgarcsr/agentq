//! Urgency from the NIST status of an algorithm and from Mosca's inequality:
//! a migration is late when `x + y > z`, where `x` is how long the data must
//! stay secret (or the signature trustworthy), `y` is how long the migration
//! takes and `z` is how long until the algorithm stops being acceptable. `x`
//! and `y` are in years and configurable; `z` is the years from today until
//! the `disallow_after` date of NIST IR 8547.

use crate::assess::Urgency;
use crate::finding::{NistStatus, Purpose};
use crate::knowledge::Date;
use chrono::{Datelike, Utc};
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
    /// A margin that fell short by less than this many years is still medium.
    pub window_years: u32,
}

impl Default for Mosca {
    fn default() -> Mosca {
        Mosca {
            confidentiality_years: 10,
            authenticity_years: 3,
            migration_years: 5,
            window_years: 3,
        }
    }
}

/// Today's date (UTC), from the system clock.
pub fn today() -> Date {
    Utc::now().date_naive()
}

/// Whole years from `today` until `deadline`, rounded down; negative once the
/// deadline has passed.
pub fn years_until(deadline: Date, today: Date) -> i32 {
    let years = deadline.year() - today.year();
    if (deadline.month(), deadline.day()) < (today.month(), today.day()) {
        years - 1
    } else {
        years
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

    /// `x + y - z`, with `z` given as `quantum_years`. Positive means the
    /// migration is already late.
    pub fn margin(&self, purpose: Purpose, quantum_years: i32) -> i32 {
        let needed = i64::from(self.shelf_life(purpose)) + i64::from(self.migration_years);
        (needed - i64::from(quantum_years)) as i32
    }

    /// The margin of an algorithm, where `z` is the years until its NIST IR
    /// 8547 `disallow_after` date. `None` when it has no such date, so the
    /// inequality does not apply.
    pub fn margin_for(
        &self,
        purpose: Purpose,
        disallow_after: Option<Date>,
        today: Date,
    ) -> Option<i32> {
        Some(self.margin(purpose, years_until(disallow_after?, today)))
    }

    /// The most urgent of three floors:
    /// - the NIST status: disallowed and not approved are high, legacy use is
    ///   medium, deprecated is low and acceptable needs nothing;
    /// - any NIST IR 8547 date makes it at least low;
    /// - with a `disallow_after` date, Mosca's inequality: high when it holds,
    ///   medium when it fails by less than the window, low beyond it.
    pub fn urgency(
        &self,
        status: NistStatus,
        deprecate_after: Option<Date>,
        disallow_after: Option<Date>,
        purpose: Purpose,
        today: Date,
    ) -> Urgency {
        let by_status = match status {
            NistStatus::Disallowed | NistStatus::NotApproved => Urgency::High,
            NistStatus::LegacyUse => Urgency::Medium,
            NistStatus::Deprecated => Urgency::Low,
            NistStatus::Acceptable => Urgency::None,
        };
        let by_dates = if deprecate_after.is_some() || disallow_after.is_some() {
            Urgency::Low
        } else {
            Urgency::None
        };
        let by_mosca = match self.margin_for(purpose, disallow_after, today) {
            Some(margin) if margin > 0 => Urgency::High,
            Some(margin) if margin > -(self.window_years as i32) => Urgency::Medium,
            Some(_) => Urgency::Low,
            None => Urgency::None,
        };
        by_status.max(by_dates).max(by_mosca)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(year: i32, month: u32, day: u32) -> Date {
        Date::from_ymd_opt(year, month, day).unwrap()
    }

    const TODAY: Date = Date::from_ymd_opt(2026, 12, 16).unwrap();

    fn deprecate() -> Option<Date> {
        Some(date(2030, 12, 31))
    }

    fn disallow() -> Option<Date> {
        Some(date(2035, 12, 31))
    }

    #[test]
    fn years_until_counts_whole_years() {
        assert_eq!(years_until(date(2030, 12, 31), TODAY), 4);
        assert_eq!(years_until(date(2030, 12, 16), TODAY), 4);
        assert_eq!(years_until(date(2030, 12, 15), TODAY), 3);
        assert_eq!(years_until(date(2025, 12, 31), TODAY), -1);
    }

    #[test]
    fn disallowed_and_not_approved_are_always_high() {
        let mosca = Mosca::default();
        for status in [NistStatus::Disallowed, NistStatus::NotApproved] {
            assert_eq!(
                mosca.urgency(status, None, None, Purpose::Hash, TODAY),
                Urgency::High,
                "{status:?}"
            );
        }
    }

    #[test]
    fn legacy_use_is_medium_and_deprecated_low() {
        let mosca = Mosca::default();
        assert_eq!(
            mosca.urgency(NistStatus::LegacyUse, None, None, Purpose::Signature, TODAY),
            Urgency::Medium
        );
        assert_eq!(
            mosca.urgency(NistStatus::Deprecated, None, None, Purpose::Hash, TODAY),
            Urgency::Low
        );
    }

    #[test]
    fn acceptable_without_dates_needs_nothing() {
        let mosca = Mosca {
            confidentiality_years: 50,
            ..Mosca::default()
        };
        assert_eq!(
            mosca.urgency(
                NistStatus::Acceptable,
                None,
                None,
                Purpose::Encryption,
                TODAY
            ),
            Urgency::None
        );
        assert_eq!(mosca.margin_for(Purpose::Encryption, None, TODAY), None);
    }

    #[test]
    fn a_deprecation_date_alone_is_low_without_the_inequality() {
        let mosca = Mosca {
            confidentiality_years: 50,
            ..Mosca::default()
        };
        assert_eq!(mosca.margin_for(Purpose::Encryption, None, TODAY), None);
        assert_eq!(
            mosca.urgency(
                NistStatus::Acceptable,
                deprecate(),
                None,
                Purpose::Encryption,
                TODAY
            ),
            Urgency::Low
        );
    }

    #[test]
    fn z_counts_until_the_disallowance_date() {
        let mosca = Mosca::default();
        // z = 9 years until 2035-12-31.
        assert_eq!(
            mosca.margin_for(Purpose::KeyExchange, disallow(), TODAY),
            Some(10 + 5 - 9)
        );
        assert_eq!(
            mosca.margin_for(Purpose::Signature, disallow(), TODAY),
            Some(3 + 5 - 9)
        );
    }

    #[test]
    fn urgency_follows_the_margin() {
        let urgency = |mosca: &Mosca| {
            mosca.urgency(
                NistStatus::Acceptable,
                deprecate(),
                disallow(),
                Purpose::Encryption,
                TODAY,
            )
        };
        // x + y = z (9) is not yet late, but there is no slack left.
        let mut mosca = Mosca {
            confidentiality_years: 5,
            migration_years: 4,
            window_years: 3,
            ..Mosca::default()
        };
        assert_eq!(urgency(&mosca), Urgency::Medium);
        mosca.migration_years = 5;
        assert_eq!(urgency(&mosca), Urgency::High);
        // Two years of slack is inside the window of three.
        mosca.migration_years = 2;
        assert_eq!(urgency(&mosca), Urgency::Medium);
        // Seven years of slack is outside it, but the dates keep it low.
        mosca.confidentiality_years = 0;
        assert_eq!(urgency(&mosca), Urgency::Low);
    }

    #[test]
    fn the_status_wins_over_a_comfortable_margin() {
        let mosca = Mosca {
            confidentiality_years: 0,
            authenticity_years: 0,
            migration_years: 0,
            ..Mosca::default()
        };
        assert_eq!(
            mosca.urgency(
                NistStatus::LegacyUse,
                deprecate(),
                disallow(),
                Purpose::Signature,
                TODAY
            ),
            Urgency::Medium
        );
    }

    #[test]
    fn a_partial_config_keeps_the_other_defaults() {
        let mosca: Mosca = toml::from_str("migration_years = 8").unwrap();
        assert_eq!(mosca.migration_years, 8);
        assert_eq!(mosca.window_years, Mosca::default().window_years);
    }

    #[test]
    fn an_old_config_with_quantum_years_still_loads() {
        let mosca: Mosca = toml::from_str("quantum_years = 9\nmigration_years = 4").unwrap();
        assert_eq!(mosca.migration_years, 4);
    }
}

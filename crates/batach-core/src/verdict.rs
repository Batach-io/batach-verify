//! Verdicts shown to consumers.
//!
//! Verdicts are deliberately distinct. "This serial is registered" and "this
//! physical item is genuine" are different claims and must never share one
//! green tick.

use serde::{Deserialize, Serialize};

use crate::entry::Carrier;
use crate::state::ItemState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// First reveal of a hidden code: a scratch-off code, or a printed code
    /// that can only be read once the product is opened.
    Verified,
    /// Valid NFC tap: the physical chip is genuine.
    Authenticated,
    /// Plain printed QR that anyone can see: the item is registered, nothing more.
    Registered,
    /// The secret code was revealed before. Possibly a copy.
    AlreadyVerified,
    /// Marked consumed. A later reveal points to a refilled or copied item.
    Consumed,
    /// Returned and awaiting manufacturer inspection.
    Returned,
    /// The batch has been recalled.
    Recalled,
    /// The label was replaced or the item destroyed.
    Void,
    /// The batch exists but was never activated. Suggests a leaked print file.
    NotInCirculation,
    /// The code does not match any item. Almost certainly a fake label.
    Unknown,
}

/// Everything needed to decide a verdict for one verification attempt.
pub struct VerifyFacts<'a> {
    /// Whether the revealed secret matched the commitment, or the NFC tap
    /// was valid. `false` also covers "no such public ID".
    pub code_ok: bool,
    pub carrier: Carrier,
    pub batch_activated: bool,
    pub batch_recalled: bool,
    pub state: &'a ItemState,
    /// How many times this secret code has been revealed before this attempt.
    pub prior_reveals: u32,
    /// The printed code can only be read once the product is opened (under
    /// the cap or inner seal). Its first reveal then proves as much as a
    /// scratch-off code's.
    pub sealed: bool,
}

/// Decide the verdict. Order matters: the most serious finding wins.
pub fn decide(f: &VerifyFacts<'_>) -> Verdict {
    if !f.code_ok {
        // Do not reveal whether the public ID exists.
        return Verdict::Unknown;
    }
    if !f.batch_activated {
        return Verdict::NotInCirculation;
    }
    if f.batch_recalled {
        return Verdict::Recalled;
    }
    match f.state {
        ItemState::Destroyed | ItemState::Voided { .. } => return Verdict::Void,
        ItemState::Quarantined { .. } => return Verdict::Returned,
        ItemState::Consumed { .. } => return Verdict::Consumed,
        ItemState::Created => return Verdict::NotInCirculation,
        _ => {}
    }
    match f.carrier {
        Carrier::Nfc => Verdict::Authenticated,
        Carrier::PlainQr if !f.sealed => Verdict::Registered,
        Carrier::ScratchOff | Carrier::PlainQr if f.prior_reveals == 0 => Verdict::Verified,
        Carrier::ScratchOff | Carrier::PlainQr => Verdict::AlreadyVerified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(state: &ItemState) -> VerifyFacts<'_> {
        VerifyFacts {
            code_ok: true,
            carrier: Carrier::ScratchOff,
            batch_activated: true,
            batch_recalled: false,
            state,
            prior_reveals: 0,
            sealed: false,
        }
    }

    #[test]
    fn first_reveal_is_verified_and_second_is_flagged() {
        let s = ItemState::Sold { by: "shop".into() };
        assert_eq!(decide(&facts(&s)), Verdict::Verified);
        assert_eq!(
            decide(&VerifyFacts {
                prior_reveals: 1,
                ..facts(&s)
            }),
            Verdict::AlreadyVerified
        );
    }

    #[test]
    fn wrong_code_is_unknown_even_if_everything_else_looks_fine() {
        let s = ItemState::Activated;
        assert_eq!(
            decide(&VerifyFacts {
                code_ok: false,
                ..facts(&s)
            }),
            Verdict::Unknown
        );
    }

    #[test]
    fn serious_findings_take_priority() {
        let s = ItemState::Activated;
        assert_eq!(
            decide(&VerifyFacts {
                batch_activated: false,
                ..facts(&s)
            }),
            Verdict::NotInCirculation
        );
        assert_eq!(
            decide(&VerifyFacts {
                batch_recalled: true,
                ..facts(&s)
            }),
            Verdict::Recalled
        );
        let consumed = ItemState::Consumed {
            by_account: "c".into(),
            at_ms: 0,
            previous: Box::new(s),
        };
        assert_eq!(decide(&facts(&consumed)), Verdict::Consumed);
    }

    #[test]
    fn carriers_give_distinct_verdicts() {
        let s = ItemState::Activated;
        assert_eq!(
            decide(&VerifyFacts {
                carrier: Carrier::Nfc,
                ..facts(&s)
            }),
            Verdict::Authenticated
        );
        assert_eq!(
            decide(&VerifyFacts {
                carrier: Carrier::PlainQr,
                ..facts(&s)
            }),
            Verdict::Registered
        );
    }

    #[test]
    fn sealed_qr_counts_like_a_scratch_off_code() {
        let s = ItemState::Activated;
        let sealed = VerifyFacts {
            carrier: Carrier::PlainQr,
            sealed: true,
            ..facts(&s)
        };
        assert_eq!(decide(&sealed), Verdict::Verified);
        assert_eq!(
            decide(&VerifyFacts {
                prior_reveals: 1,
                ..sealed
            }),
            Verdict::AlreadyVerified
        );
        let used = ItemState::Consumed {
            by_account: "c".into(),
            at_ms: 0,
            previous: Box::new(ItemState::Activated),
        };
        assert_eq!(
            decide(&VerifyFacts {
                carrier: Carrier::PlainQr,
                sealed: true,
                ..facts(&used)
            }),
            Verdict::Consumed
        );
    }
}

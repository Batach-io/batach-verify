//! The item state machine.
//!
//! These rules are enforced twice: by the API before an entry is accepted,
//! and by the open-source verifier when anyone replays the public log. Both
//! call [`apply`], so they cannot disagree.
//!
//! ```text
//! Created -> Activated -> Shipped -> Received -> Sold -> Consumed
//!                 ^           ^          |         |
//!                 |           +----------+         +-> Quarantined -> Activated (cleared)
//!                 |        (onward shipment)                     \-> Destroyed
//!                 +------------------------------------------------ (clear)
//! The manufacturer can also destroy items that are Created (spoiled or
//! unused labels) or Activated (stock it still holds).
//! Recall is a batch-level flag and overrides every item state in verdicts.
//! ```

use serde::{Deserialize, Serialize};

use crate::{OrgId, PublicId, UnixMillis};

/// How long a consumer may undo their own "consumed" mark.
pub const CONSUMER_UNDO_WINDOW_MS: UnixMillis = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ItemState {
    /// Registered in a batch that has not been activated.
    Created,
    /// In circulation and held by the manufacturer.
    Activated,
    /// Shipped to a retailer or distributor, not yet received.
    Shipped { to: OrgId },
    /// Held by a retailer or distributor.
    Received { by: OrgId },
    /// Sold by a retailer.
    Sold { by: OrgId },
    /// Marked consumed by a consumer. `previous` is restored on undo.
    Consumed {
        by_account: String,
        at_ms: UnixMillis,
        previous: Box<ItemState>,
    },
    /// Returned by the retailer that sold it, awaiting manufacturer inspection.
    Quarantined { returned_by: OrgId },
    /// Destroyed by the manufacturer after inspection. Terminal.
    Destroyed,
    /// Label replaced; the item now lives under a new public ID. Terminal.
    Voided { replaced_by: PublicId },
}

/// Who is acting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Actor {
    Manufacturer {
        org: OrgId,
    },
    Retailer {
        org: OrgId,
    },
    /// A consumer, identified only by a hash of their account.
    Consumer {
        account: String,
    },
}

/// An action on a single item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ItemAction {
    Ship {
        to: OrgId,
    },
    Receive,
    Sell,
    Consume,
    UndoConsume {
        reason: Option<String>,
    },
    Return,
    Clear,
    Destroy,
    /// Record a refund against a returned item. State is unchanged.
    Refund {
        reason: Option<String>,
    },
}

/// Facts about the item that the rules depend on but that live elsewhere.
pub struct ItemContext<'a> {
    /// The manufacturer that owns the item's batch.
    pub manufacturer: &'a str,
    /// Whether `retailer` has accepted an invitation from this manufacturer.
    pub is_retailer: &'a dyn Fn(&str) -> bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("{action} is not allowed from state {state}")]
    InvalidTransition {
        action: &'static str,
        state: &'static str,
    },
    #[error("{0} is not allowed to perform this action")]
    WrongActor(&'static str),
    #[error("{0} is not a retailer of this manufacturer")]
    NotARetailer(OrgId),
    #[error("the consumer undo window has closed; only the manufacturer can reverse this")]
    UndoWindowClosed,
    #[error("a manufacturer reversal must give a reason")]
    ReasonRequired,
}

impl ItemState {
    pub fn name(&self) -> &'static str {
        match self {
            ItemState::Created => "created",
            ItemState::Activated => "activated",
            ItemState::Shipped { .. } => "shipped",
            ItemState::Received { .. } => "received",
            ItemState::Sold { .. } => "sold",
            ItemState::Consumed { .. } => "consumed",
            ItemState::Quarantined { .. } => "quarantined",
            ItemState::Destroyed => "destroyed",
            ItemState::Voided { .. } => "voided",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, ItemState::Destroyed | ItemState::Voided { .. })
    }
}

impl ItemAction {
    pub fn name(&self) -> &'static str {
        match self {
            ItemAction::Ship { .. } => "ship",
            ItemAction::Receive => "receive",
            ItemAction::Sell => "sell",
            ItemAction::Consume => "consume",
            ItemAction::UndoConsume { .. } => "undo_consume",
            ItemAction::Return => "return",
            ItemAction::Clear => "clear",
            ItemAction::Destroy => "destroy",
            ItemAction::Refund { .. } => "refund",
        }
    }
}

/// Apply `action` by `actor` to an item in `state` at time `now_ms`.
///
/// Returns the new state, or the rule that forbids the action.
pub fn apply(
    state: &ItemState,
    action: &ItemAction,
    actor: &Actor,
    ctx: &ItemContext<'_>,
    now_ms: UnixMillis,
) -> Result<ItemState, RuleError> {
    use ItemAction as A;
    use ItemState as S;

    let invalid = || RuleError::InvalidTransition {
        action: action.name(),
        state: state.name(),
    };
    let is_manufacturer = matches!(actor, Actor::Manufacturer { org } if org == ctx.manufacturer);

    match action {
        // The manufacturer ships from its own stock; a distributor ships
        // onward from stock it has received. The recipient must be an invited
        // retailer of the same manufacturer.
        A::Ship { to } => {
            let may_ship = match (state, actor) {
                (S::Activated, _) => is_manufacturer,
                (S::Received { by }, Actor::Retailer { org }) => by == org,
                _ => return Err(invalid()),
            };
            if !may_ship {
                return Err(RuleError::WrongActor("only the current holder"));
            }
            if !(ctx.is_retailer)(to) {
                return Err(RuleError::NotARetailer(to.clone()));
            }
            Ok(S::Shipped { to: to.clone() })
        }

        // Only the retailer the item was shipped to can receive it.
        A::Receive => match (state, actor) {
            (S::Shipped { to }, Actor::Retailer { org }) if to == org => {
                Ok(S::Received { by: org.clone() })
            }
            (S::Shipped { .. }, _) => Err(RuleError::WrongActor("only the addressed retailer")),
            _ => Err(invalid()),
        },

        // Only the retailer holding the item can sell it.
        A::Sell => match (state, actor) {
            (S::Received { by }, Actor::Retailer { org }) if by == org => {
                Ok(S::Sold { by: org.clone() })
            }
            (S::Received { .. }, _) => Err(RuleError::WrongActor("only the holding retailer")),
            _ => Err(invalid()),
        },

        // Many items reach consumers through shops that are not on Batach,
        // so consumption is accepted from any in-circulation state.
        A::Consume => match (state, actor) {
            (
                S::Activated | S::Shipped { .. } | S::Received { .. } | S::Sold { .. },
                Actor::Consumer { account },
            ) => Ok(S::Consumed {
                by_account: account.clone(),
                at_ms: now_ms,
                previous: Box::new(state.clone()),
            }),
            (S::Activated | S::Shipped { .. } | S::Received { .. } | S::Sold { .. }, _) => {
                Err(RuleError::WrongActor("only a consumer"))
            }
            _ => Err(invalid()),
        },

        // The consumer who marked it may undo within 24 hours. After that,
        // or for anyone else's mark, only the manufacturer with a reason.
        A::UndoConsume { reason } => {
            let S::Consumed {
                by_account,
                at_ms,
                previous,
            } = state
            else {
                return Err(invalid());
            };
            match actor {
                Actor::Consumer { account } if account == by_account => {
                    if now_ms - at_ms <= CONSUMER_UNDO_WINDOW_MS {
                        Ok((**previous).clone())
                    } else {
                        Err(RuleError::UndoWindowClosed)
                    }
                }
                _ if is_manufacturer => match reason.as_deref() {
                    Some(r) if !r.trim().is_empty() => Ok((**previous).clone()),
                    _ => Err(RuleError::ReasonRequired),
                },
                _ => Err(RuleError::WrongActor(
                    "only the marking consumer or the manufacturer",
                )),
            }
        }

        // Only the retailer that sold the item can accept its return.
        A::Return => match (state, actor) {
            (S::Sold { by }, Actor::Retailer { org }) if by == org => Ok(S::Quarantined {
                returned_by: org.clone(),
            }),
            (S::Sold { .. }, _) => Err(RuleError::WrongActor("only the selling retailer")),
            _ => Err(invalid()),
        },

        // After inspection the manufacturer clears the item back into its
        // own stock, or destroys it.
        A::Clear | A::Destroy => match state {
            S::Quarantined { .. } if is_manufacturer => Ok(match action {
                A::Clear => S::Activated,
                _ => S::Destroyed,
            }),
            // Spoiled or unused labels, and stock the manufacturer still
            // holds, can be destroyed so their codes never verify.
            S::Created | S::Activated if is_manufacturer && matches!(action, A::Destroy) => {
                Ok(S::Destroyed)
            }
            S::Quarantined { .. } | S::Created | S::Activated if matches!(action, A::Destroy) => {
                Err(RuleError::WrongActor("only the manufacturer"))
            }
            S::Quarantined { .. } => Err(RuleError::WrongActor("only the manufacturer")),
            _ => Err(invalid()),
        },

        // Only the retailer that accepted the return can record its refund.
        A::Refund { .. } => match (state, actor) {
            (S::Quarantined { returned_by }, Actor::Retailer { org }) if returned_by == org => {
                Ok(state.clone())
            }
            (S::Quarantined { .. }, _) => Err(RuleError::WrongActor(
                "only the retailer that accepted the return",
            )),
            _ => Err(invalid()),
        },
    }
}

/// Whether a label on an item in `state` may be reissued. The replacement
/// takes over this state and the old public ID becomes Voided.
pub fn can_reissue(state: &ItemState) -> bool {
    !state.is_terminal() && !matches!(state, ItemState::Created)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: UnixMillis = 60 * 60 * 1000;

    fn mfr() -> Actor {
        Actor::Manufacturer { org: "acme".into() }
    }
    fn shop(name: &str) -> Actor {
        Actor::Retailer { org: name.into() }
    }
    fn consumer(name: &str) -> Actor {
        Actor::Consumer {
            account: name.into(),
        }
    }

    fn step(
        state: &ItemState,
        action: ItemAction,
        actor: Actor,
        now: UnixMillis,
    ) -> Result<ItemState, RuleError> {
        let is_retailer = |r: &str| r == "shop-a" || r == "shop-b";
        let ctx = ItemContext {
            manufacturer: "acme",
            is_retailer: &is_retailer,
        };
        apply(state, &action, &actor, &ctx, now)
    }

    #[test]
    fn happy_path_through_sale_and_consumption() {
        let s = ItemState::Activated;
        let s = step(
            &s,
            ItemAction::Ship {
                to: "shop-a".into(),
            },
            mfr(),
            0,
        )
        .expect("ship");
        let s = step(&s, ItemAction::Receive, shop("shop-a"), 0).expect("receive");
        let s = step(&s, ItemAction::Sell, shop("shop-a"), 0).expect("sell");
        let s = step(&s, ItemAction::Consume, consumer("c1"), 0).expect("consume");
        assert_eq!(s.name(), "consumed");
    }

    #[test]
    fn retailer_cannot_receive_what_was_not_shipped_to_it() {
        let s = ItemState::Shipped {
            to: "shop-a".into(),
        };
        assert!(matches!(
            step(&s, ItemAction::Receive, shop("shop-b"), 0),
            Err(RuleError::WrongActor(_))
        ));
        let s = ItemState::Activated;
        assert!(matches!(
            step(&s, ItemAction::Receive, shop("shop-a"), 0),
            Err(RuleError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn cannot_ship_to_an_uninvited_retailer() {
        assert_eq!(
            step(
                &ItemState::Activated,
                ItemAction::Ship { to: "rogue".into() },
                mfr(),
                0
            ),
            Err(RuleError::NotARetailer("rogue".into()))
        );
    }

    #[test]
    fn distributor_can_ship_onward_but_another_retailer_cannot() {
        let s = ItemState::Received {
            by: "shop-a".into(),
        };
        assert!(
            step(
                &s,
                ItemAction::Ship {
                    to: "shop-b".into()
                },
                shop("shop-a"),
                0
            )
            .is_ok()
        );
        assert!(
            step(
                &s,
                ItemAction::Ship {
                    to: "shop-b".into()
                },
                shop("shop-b"),
                0
            )
            .is_err()
        );
    }

    #[test]
    fn only_selling_retailer_can_accept_return_and_item_is_quarantined() {
        let s = ItemState::Sold {
            by: "shop-a".into(),
        };
        assert!(step(&s, ItemAction::Return, shop("shop-b"), 0).is_err());
        let q = step(&s, ItemAction::Return, shop("shop-a"), 0).expect("return");
        assert_eq!(q.name(), "quarantined");
        assert!(step(&q, ItemAction::Sell, shop("shop-a"), 0).is_err());
        assert_eq!(
            step(&q, ItemAction::Clear, mfr(), 0),
            Ok(ItemState::Activated)
        );
        assert_eq!(
            step(&q, ItemAction::Destroy, mfr(), 0),
            Ok(ItemState::Destroyed)
        );
        assert!(step(&q, ItemAction::Clear, shop("shop-a"), 0).is_err());
    }

    #[test]
    fn manufacturer_can_destroy_unused_labels_and_stock_it_holds() {
        for s in [ItemState::Created, ItemState::Activated] {
            assert_eq!(
                step(&s, ItemAction::Destroy, mfr(), 0),
                Ok(ItemState::Destroyed)
            );
            assert!(matches!(
                step(&s, ItemAction::Destroy, shop("shop-a"), 0),
                Err(RuleError::WrongActor(_))
            ));
            assert!(step(&s, ItemAction::Clear, mfr(), 0).is_err());
        }
        let shipped = step(
            &ItemState::Activated,
            ItemAction::Ship {
                to: "shop-a".into(),
            },
            mfr(),
            0,
        )
        .expect("ship");
        assert!(step(&shipped, ItemAction::Destroy, mfr(), 0).is_err());
    }

    #[test]
    fn consumer_can_undo_within_24_hours_only() {
        let sold = ItemState::Sold {
            by: "shop-a".into(),
        };
        let c = step(&sold, ItemAction::Consume, consumer("c1"), 0).expect("consume");
        let undo = ItemAction::UndoConsume { reason: None };
        assert_eq!(
            step(&c, undo.clone(), consumer("c1"), 23 * HOUR),
            Ok(sold.clone())
        );
        assert_eq!(
            step(&c, undo.clone(), consumer("c1"), 25 * HOUR),
            Err(RuleError::UndoWindowClosed)
        );
        assert!(step(&c, undo, consumer("someone-else"), HOUR).is_err());
    }

    #[test]
    fn manufacturer_can_undo_any_time_with_a_reason() {
        let sold = ItemState::Sold {
            by: "shop-a".into(),
        };
        let c = step(&sold, ItemAction::Consume, consumer("c1"), 0).expect("consume");
        assert_eq!(
            step(
                &c,
                ItemAction::UndoConsume { reason: None },
                mfr(),
                100 * HOUR
            ),
            Err(RuleError::ReasonRequired)
        );
        assert_eq!(
            step(
                &c,
                ItemAction::UndoConsume {
                    reason: Some("marked by mistake".into())
                },
                mfr(),
                100 * HOUR
            ),
            Ok(sold)
        );
    }

    #[test]
    fn consumed_item_cannot_be_consumed_again_or_sold() {
        let c = step(
            &ItemState::Activated,
            ItemAction::Consume,
            consumer("c1"),
            0,
        )
        .expect("consume");
        assert!(step(&c, ItemAction::Consume, consumer("c2"), 0).is_err());
        assert!(step(&c, ItemAction::Sell, shop("shop-a"), 0).is_err());
    }

    #[test]
    fn terminal_states_accept_nothing() {
        for s in [
            ItemState::Destroyed,
            ItemState::Voided {
                replaced_by: "X".into(),
            },
        ] {
            assert!(step(&s, ItemAction::Consume, consumer("c1"), 0).is_err());
            assert!(!can_reissue(&s));
        }
    }

    #[test]
    fn refund_only_by_returning_retailer_and_state_unchanged() {
        let q = ItemState::Quarantined {
            returned_by: "shop-a".into(),
        };
        let refund = ItemAction::Refund {
            reason: Some("faulty".into()),
        };
        assert_eq!(step(&q, refund.clone(), shop("shop-a"), 0), Ok(q.clone()));
        assert!(step(&q, refund.clone(), shop("shop-b"), 0).is_err());
        assert!(
            step(
                &ItemState::Sold {
                    by: "shop-a".into()
                },
                refund,
                shop("shop-a"),
                0
            )
            .is_err()
        );
    }
}

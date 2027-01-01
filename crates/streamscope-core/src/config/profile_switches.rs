//! Which items of a catalog a profile runs. An item (a transform script, an expert) is made
//! once, outside any profile; a profile only says "on" or "off" of it.
//!
//! The one statement of the rule: the control plane resolves with it, and a
//! gateway receives the answer.

use std::collections::{BTreeSet, HashMap};

use uuid::Uuid;

/// What one profile says, by item. An item it says nothing of is absent.
pub type Switches = HashMap<Uuid, bool>;

/// Whether a profile runs an item, from what it says itself (`own`) and what the
/// Default it is built on says (`base`: `None` for the Default itself and for a
/// Standalone profile, which are built on nothing).
pub fn runs(own: Option<bool>, base: Option<bool>) -> bool {
    own.or(base).unwrap_or(false)
}

/// The items a profile runs; `base` is the Default's switches for a Layered
/// profile, `None` for any other.
pub fn running(own: &Switches, base: Option<&Switches>) -> BTreeSet<Uuid> {
    own.keys()
        .chain(base.into_iter().flat_map(|b| b.keys()))
        .filter(|id| runs(own.get(*id).copied(), base.and_then(|b| b.get(*id).copied())))
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_speaks_before_the_default_it_is_built_on() {
        for (own, base, expected) in [
            (None, None, false),
            (Some(true), None, true),
            (Some(false), None, false),
            (None, Some(true), true),
            (None, Some(false), false),
            (Some(true), Some(true), true),
            (Some(true), Some(false), true),
            (Some(false), Some(true), false),
            (Some(false), Some(false), false),
        ] {
            assert_eq!(runs(own, base), expected, "own {own:?}, base {base:?}");
        }
    }

    #[test]
    fn a_layered_profile_adds_and_leaves_out() {
        let [a, b, c, d] = [1u128, 2, 3, 4].map(Uuid::from_u128);
        let default = Switches::from([(a, true), (b, true), (d, false)]);
        let own = Switches::from([(b, false), (c, true)]);
        assert_eq!(running(&own, Some(&default)), BTreeSet::from([a, c]));
        // Standalone: nothing of the Default reaches it.
        assert_eq!(running(&own, None), BTreeSet::from([c]));
        assert_eq!(running(&Switches::new(), Some(&default)), BTreeSet::from([a, b]));
        assert!(running(&Switches::new(), None).is_empty());
    }
}

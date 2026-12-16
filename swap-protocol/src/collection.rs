//! The `swap.swaps` collection: its policy, the natural key of a swap's record and the key of
//! its claim (swap spec Section 6).

use pubky_dispatch_client::app::Collection;
use pubky_dispatch_core::enc::lp;
use pubky_dispatch_core::ident::Policy;

/// The collection's name.
pub const SWAPS: &str = "swap.swaps";

/// The label of a record's natural key (swap spec Section 6).
pub const SWAPS_LABEL: &str = "swap/v1/swaps";

/// The label of a swap's claim key (swap spec Section 6, One driver).
pub const CLAIM_LABEL: &str = "swap/v1/claim";

/// The collection's fixed policy: read scope `swap`, write scopes `[swap]`, no create or
/// delete scope, and permanent with no generation, so no app deletes a swap's record and a
/// missing one raises the rollback alarm (Dispatch spec 10.3.1).
pub fn policy() -> Policy {
    Policy::new("swap", &["swap"]).permanent(None)
}

/// The collection as the client declares it.
pub fn collection() -> Collection {
    Collection::new(SWAPS, policy())
}

/// A record's natural key: `lp("swap/v1/swaps", provider identity, quote_id)`, the identity
/// as its 32 raw bytes and `quote_id` as its 16 raw UUID bytes. The Dispatch blinds it with
/// `record_blind` (Dispatch spec 10.3, 13.3).
pub fn natural_key(provider: &[u8; 32], quote_id: &[u8; 16]) -> Vec<u8> {
    lp(&[SWAPS_LABEL.as_bytes(), provider, quote_id])
}

/// The input of a swap's claim key, `lp("swap/v1/claim", provider identity, quote_id)`, which
/// the app blinds with its naming key, so it can't collide with another protocol's claim keys
/// on the identity (swap spec Section 6, One driver).
pub fn claim_input(provider: &[u8; 32], quote_id: &[u8; 16]) -> Vec<u8> {
    lp(&[CLAIM_LABEL.as_bytes(), provider, quote_id])
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROVIDER: [u8; 32] = [7; 32];
    const QUOTE: [u8; 16] = [9; 16];

    #[test]
    fn test_collection_policy_is_permanent_swap_only() {
        let p = policy();
        assert_eq!(p.read_scope, "swap");
        assert_eq!(p.write_scopes, vec!["swap".to_owned()]);
        assert!(p.permanent.is_some());
        assert!(p.create_scope.is_none() && p.delete_scope.is_none());
    }

    #[test]
    fn test_collection_natural_key_is_labelled_lp() {
        let key = natural_key(&PROVIDER, &QUOTE);
        assert_eq!(key.get(..4), Some(&[0, 0, 0, 13][..]));
        assert_eq!(key.get(4..17), Some(SWAPS_LABEL.as_bytes()));
        assert_eq!(key.len(), 4 + 13 + 4 + 32 + 4 + 16);
    }

    #[test]
    fn test_collection_claim_input_differs_from_natural_key() {
        assert_ne!(
            claim_input(&PROVIDER, &QUOTE),
            natural_key(&PROVIDER, &QUOTE)
        );
        assert_ne!(
            claim_input(&PROVIDER, &QUOTE),
            claim_input(&PROVIDER, &[8; 16])
        );
    }
}

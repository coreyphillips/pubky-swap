//! The protocol's scopes and the Dispatch permissions each needs (swap spec Section 2).

use pubky_dispatch_core::scopes::{self as dispatch_scopes, Permission};

/// The protocol's name, and the root of its scopes and kinds (swap spec Section 1).
pub const PROTOCOL: &str = "swap";

/// A scope of this protocol (swap spec Section 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SwapScope {
    /// `swap`, held by owner apps: it sends RFQs, commits and requests, and shares the
    /// `swap.swaps` collection, so it has keys.
    Swap,
    /// `swap_provide`, held by provider apps: it quotes and answers, and shares no data.
    SwapProvide,
}

impl SwapScope {
    /// Every scope of the protocol, in table order.
    pub const ALL: [SwapScope; 2] = [SwapScope::Swap, SwapScope::SwapProvide];

    /// The scope's name.
    pub fn name(self) -> &'static str {
        match self {
            SwapScope::Swap => "swap",
            SwapScope::SwapProvide => "swap_provide",
        }
    }

    /// Whether the scope gets a Shared Data Key: `swap` does, for `swap.swaps`.
    pub fn has_keys(self) -> bool {
        matches!(self, SwapScope::Swap)
    }

    /// The scope named `name`, if it is one of this protocol's.
    pub fn parse(name: &str) -> Option<SwapScope> {
        SwapScope::ALL.into_iter().find(|s| s.name() == name)
    }

    /// The Dispatch permissions the scope needs (swap spec Section 2).
    pub fn permissions(self) -> &'static [Permission] {
        match self {
            SwapScope::Swap => &[
                Permission::ClaimsRead,
                Permission::ClaimsWrite,
                Permission::ReplyAdd,
            ],
            SwapScope::SwapProvide => &[
                Permission::ListsRead,
                Permission::ListsManage,
                Permission::ReplyAdd,
            ],
        }
    }
}

/// Whether `name` falls under this protocol's roots: `swap`, or `swap` followed by `_` or
/// `-` and more (Dispatch wire 3.1, "Scope roots").
pub fn is_own_root(name: &str) -> bool {
    let root = name.split(':').next().unwrap_or(name);
    dispatch_scopes::owns_root(PROTOCOL, root)
}

/// Check the scopes an app asks the signer for: the Dispatch's scope rule, then no name under
/// this protocol's roots that it doesn't define, such as `swap_x` or `swap:label`.
///
/// # Errors
///
/// The rule the request breaks. The message never repeats a scope.
pub fn check_requested_scopes(scopes: &[&str]) -> Result<(), String> {
    let owned: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
    dispatch_scopes::check_scopes(&owned).map_err(|e| e.to_string())?;
    if scopes
        .iter()
        .any(|s| is_own_root(s) && SwapScope::parse(s).is_none())
    {
        return Err(
            "swap spec Section 2: a scope under the swap roots that the protocol doesn't define"
                .into(),
        );
    }
    Ok(())
}

/// The Dispatch permissions this protocol's scopes in `scopes` need, each once, in the
/// Dispatch's fixed order. Other names grant nothing here.
pub fn permissions_for(scopes: &[&str]) -> Vec<Permission> {
    let granted: Vec<Permission> = scopes
        .iter()
        .filter_map(|s| SwapScope::parse(s))
        .flat_map(|s| s.permissions().iter().copied())
        .collect();
    Permission::ALL
        .into_iter()
        .filter(|p| granted.contains(p))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scopes_owner_needs_claims_and_reply() {
        assert_eq!(
            permissions_for(&["swap"]),
            vec![
                Permission::ClaimsRead,
                Permission::ClaimsWrite,
                Permission::ReplyAdd
            ]
        );
    }

    #[test]
    fn test_scopes_provider_needs_lists_and_reply() {
        assert_eq!(
            permissions_for(&["swap_provide"]),
            vec![
                Permission::ListsRead,
                Permission::ListsManage,
                Permission::ReplyAdd
            ]
        );
    }

    #[test]
    fn test_scopes_union_is_ordered_and_once() {
        assert_eq!(
            permissions_for(&["swap_provide", "swap"]),
            Permission::ALL.to_vec()
        );
    }

    #[test]
    fn test_scopes_other_names_grant_nothing() {
        assert!(permissions_for(&["paykit_pay", "chat"]).is_empty());
    }

    #[test]
    fn test_scopes_request_with_both_scopes_passes() {
        assert_eq!(check_requested_scopes(&["swap", "swap_provide"]), Ok(()));
    }

    #[test]
    fn test_scopes_request_with_undefined_swap_name_fails() {
        assert!(check_requested_scopes(&["swap", "swap_x"]).is_err());
        assert!(check_requested_scopes(&["swap-pay"]).is_err());
    }

    #[test]
    fn test_scopes_request_breaking_dispatch_rule_fails() {
        assert!(check_requested_scopes(&["swap", "swap"]).is_err());
    }

    #[test]
    fn test_scopes_only_swap_has_keys() {
        assert!(SwapScope::Swap.has_keys());
        assert!(!SwapScope::SwapProvide.has_keys());
    }
}

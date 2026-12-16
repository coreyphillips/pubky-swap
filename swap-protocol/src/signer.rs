//! The signer's side of the protocol: the scopes an app may ask for and the permissions
//! they need (swap spec Section 2; Dispatch spec 3.2, Approval).

use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_signer::protocol::{Protocol, ScopeDef};

use crate::scopes::{self, SwapScope, PROTOCOL};

/// The `swap` protocol as a signer knows it, to register with the signer's `Protocols`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SwapSignerProtocol;

impl Protocol for SwapSignerProtocol {
    /// `swap`: the signer takes it to own the roots `swap` and `swap_` or `swap-` followed by
    /// more characters (Dispatch wire 3.1, "Scope roots").
    fn name(&self) -> &str {
        PROTOCOL
    }

    /// `swap`, with keys, and `swap_provide`, without (swap spec Section 2).
    fn scopes(&self) -> Vec<ScopeDef> {
        SwapScope::ALL
            .into_iter()
            .map(|s| {
                if s.has_keys() {
                    ScopeDef::keyed(s.name())
                } else {
                    ScopeDef::unkeyed(s.name())
                }
            })
            .collect()
    }

    /// The Dispatch's scope rule, and no name under the swap roots the protocol doesn't define.
    fn check_scopes(&self, scopes: &[&str]) -> Result<(), String> {
        scopes::check_requested_scopes(scopes)
    }

    /// The permissions swap spec Section 2 gives `scopes`.
    fn permissions(&self, scopes: &[&str]) -> Vec<Permission> {
        scopes::permissions_for(scopes)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_signer::protocol::Protocols;

    use super::*;

    #[test]
    fn test_signer_protocol_registers_with_the_signer() {
        assert!(Protocols::new(vec![Arc::new(SwapSignerProtocol)]).is_ok());
    }

    #[test]
    fn test_signer_protocol_declares_both_scopes() {
        let names: Vec<String> = SwapSignerProtocol
            .scopes()
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, vec!["swap".to_owned(), "swap_provide".to_owned()]);
    }

    #[test]
    fn test_signer_protocol_refuses_an_undefined_scope() {
        assert!(SwapSignerProtocol.check_scopes(&["swap_admin"]).is_err());
    }
}

//! The `swap` protocol on Pubky Dispatch, as `specs/swap/spec.md` in pubky/paykit-rs defines
//! it ("swap spec" below): its scopes, kinds, records and checks, for owner wallets and swap
//! providers. The HTLC engine (lockup scripts, claims and refunds) stays in `swap-common`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod client;
pub mod collection;
pub mod frame;
pub mod kinds;
pub mod record;
pub mod scopes;
pub mod signer;

pub use client::SwapProtocol;
pub use kinds::{Kind, Sats};
pub use record::{merge, merge_change, SwapRecord};
pub use scopes::{SwapScope, PROTOCOL};
pub use signer::SwapSignerProtocol;

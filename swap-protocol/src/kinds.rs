//! The protocol's message kinds and their bodies (swap spec Section 5).
//!
//! Each body type parses from a message's `body` and checks its kind's rules. Unknown body
//! members are ignored. Amounts are integer satoshi strings, times integer Unix seconds, and
//! block heights and counts integers. Hashes, keys and preimages are lowercase hex.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use pubky_dispatch_core::enc::hash;
use pubky_dispatch_core::message::Message;

use crate::record::KeptMessage;
use crate::scopes::SwapScope;

/// The most bytes of JSON a commit, contract, refusal or request takes (swap spec Section 5).
pub const MAX_SMALL_MESSAGE: usize = 6_144;

/// The most entries a `swap.list` page asks for, and the default (swap spec Section 5).
pub const MAX_LIST_LIMIT: u64 = 16;
/// The page size of a `swap.list_request` that names none.
pub const DEFAULT_LIST_LIMIT: u64 = 10;

/// The most bytes an `owner_ref` takes (swap spec Section 5).
pub const MAX_OWNER_REF: usize = 63;

/// How a kind travels (swap spec Section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// The provider's quote endpoint, in a frame (swap spec Section 4).
    QuoteEndpoint,
    /// The Dispatch.
    Dispatch,
    /// Either: a refusal answers on the carrier of the request it refuses.
    Either,
}

/// A message kind of this protocol (swap spec Section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// `swap.rfq`, owner to provider.
    Rfq,
    /// `swap.quote`, provider to owner.
    Quote,
    /// `swap.commit`, owner to provider.
    Commit,
    /// `swap.contract`, provider to owner.
    Contract,
    /// `swap.status`, provider to owner.
    Status,
    /// `swap.status_request`, owner to provider.
    StatusRequest,
    /// `swap.list_request`, owner to provider.
    ListRequest,
    /// `swap.list`, provider to owner.
    List,
    /// `swap.refusal`, provider to owner.
    Refusal,
}

impl Kind {
    /// Every kind, in table order.
    pub const ALL: [Kind; 9] = [
        Kind::Rfq,
        Kind::Quote,
        Kind::Commit,
        Kind::Contract,
        Kind::Status,
        Kind::StatusRequest,
        Kind::ListRequest,
        Kind::List,
        Kind::Refusal,
    ];

    /// The kind's wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Rfq => "swap.rfq",
            Kind::Quote => "swap.quote",
            Kind::Commit => "swap.commit",
            Kind::Contract => "swap.contract",
            Kind::Status => "swap.status",
            Kind::StatusRequest => "swap.status_request",
            Kind::ListRequest => "swap.list_request",
            Kind::List => "swap.list",
            Kind::Refusal => "swap.refusal",
        }
    }

    /// The kind named `name`, if it is one of this protocol's.
    pub fn parse(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == name)
    }

    /// The scope that sends the kind (swap spec Section 2).
    pub fn sender(self) -> SwapScope {
        match self {
            Kind::Rfq | Kind::Commit | Kind::StatusRequest | Kind::ListRequest => SwapScope::Swap,
            _ => SwapScope::SwapProvide,
        }
    }

    /// The scope that receives the kind (swap spec Section 2).
    pub fn recipient(self) -> SwapScope {
        match self.sender() {
            SwapScope::Swap => SwapScope::SwapProvide,
            SwapScope::SwapProvide => SwapScope::Swap,
        }
    }

    /// How the kind travels (swap spec Section 5).
    pub fn carrier(self) -> Carrier {
        match self {
            Kind::Rfq | Kind::Quote => Carrier::QuoteEndpoint,
            Kind::Refusal => Carrier::Either,
            _ => Carrier::Dispatch,
        }
    }

    /// Whether the kind may arrive in the Dispatch inbox.
    pub fn on_dispatch(self) -> bool {
        self.carrier() != Carrier::QuoteEndpoint
    }

    /// Whether a message of the kind must name what it answers in `refs[0]` (swap spec
    /// Section 5): every kind but the RFQ and the two requests.
    pub fn answers(self) -> bool {
        !matches!(self, Kind::Rfq | Kind::StatusRequest | Kind::ListRequest)
    }

    /// Whether the kind is held to [`MAX_SMALL_MESSAGE`]: a commit, contract, refusal or
    /// request (swap spec Section 5).
    pub fn is_small(self) -> bool {
        matches!(
            self,
            Kind::Commit | Kind::Contract | Kind::Refusal | Kind::StatusRequest | Kind::ListRequest
        )
    }
}

/// A body that breaks its kind's rules. The text names the member and the rule, never the
/// body's content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyError(pub String);

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BodyError {}

fn bad<T>(rule: &str) -> Result<T, BodyError> {
    Err(BodyError(format!("swap spec Section 5: {rule}")))
}

/// A swap's direction (swap spec Section 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    /// The owner pays Lightning and receives on chain.
    Reverse,
    /// The owner pays on chain and receives Lightning.
    Submarine,
}

/// A lockup's lock profile (swap spec Section 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockProfile {
    /// A P2WSH HTLC.
    P2wsh,
    /// Boltz's taproot swap tree.
    TaprootBoltz,
}

/// An amount in whole satoshis, carried as an integer string (swap spec Section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sats(pub u64);

impl Serialize for Sats {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Sats {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        parse_sats(&text).ok_or_else(|| serde::de::Error::custom("not an integer satoshi string"))
    }
}

/// The amount `text` names: ASCII digits with no sign and no leading zero, within `u64`.
pub fn parse_sats(text: &str) -> Option<Sats> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !canonical {
        return None;
    }
    text.parse().ok().map(Sats)
}

/// Whether `id` is a UUID v4 in lowercase hyphenated form (swap spec Section 5).
pub fn is_uuid_v4(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() != 36 {
        return false;
    }
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    let shape = b.iter().enumerate().all(|(i, &c)| match i {
        8 | 13 | 18 | 23 => c == b'-',
        _ => hex(c),
    });
    shape && b.get(14) == Some(&b'4') && matches!(b.get(19), Some(b'8' | b'9' | b'a' | b'b'))
}

/// The 16 raw bytes of a UUID v4 `id`, if it is one.
pub fn uuid_bytes(id: &str) -> Option<[u8; 16]> {
    if !is_uuid_v4(id) {
        return None;
    }
    let digits: String = id.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(digits.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn is_hex(text: &str, bytes: usize) -> bool {
    text.len() == bytes * 2
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Whether `pubkey` is a compressed secp256k1 key in lowercase hex.
pub fn is_compressed_pubkey(pubkey: &str) -> bool {
    is_hex(pubkey, 33) && (pubkey.starts_with("02") || pubkey.starts_with("03"))
}

/// Whether `owner_ref` is 1 to 63 bytes of printable ASCII (swap spec Section 5).
pub fn is_owner_ref(owner_ref: &str) -> bool {
    (1..=MAX_OWNER_REF).contains(&owner_ref.len())
        && owner_ref.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// The Lightning Payment Endpoint Identifier this protocol swaps (swap spec Section 3).
pub const LIGHTNING: &str = "btc-lightning-bolt11";

/// Whether `pei` is an on-chain identifier this protocol swaps: `btc-<network>-` followed by
/// `p2tr`, `p2wpkh`, `p2sh` or `p2pkh` (swap spec Section 3).
pub fn is_onchain_pei(pei: &str) -> bool {
    let Some(rest) = pei.strip_prefix("btc-") else {
        return false;
    };
    let Some((network, script)) = rest.split_once('-') else {
        return false;
    };
    matches!(network, "bitcoin" | "testnet" | "signet" | "regtest")
        && matches!(script, "p2tr" | "p2wpkh" | "p2sh" | "p2pkh")
}

fn check_edge(dir: Dir, from: &str, to: &str) -> Result<(), BodyError> {
    let fits = match dir {
        Dir::Reverse => from == LIGHTNING && is_onchain_pei(to),
        Dir::Submarine => is_onchain_pei(from) && to == LIGHTNING,
    };
    if fits {
        Ok(())
    } else {
        bad("`from` and `to` are not a swap edge for `dir`")
    }
}

fn parse<T: for<'de> Deserialize<'de>>(
    body: &Map<String, Value>,
    kind: Kind,
) -> Result<T, BodyError> {
    serde_json::from_value(Value::Object(body.clone())).map_err(|_| {
        BodyError(format!(
            "swap spec Section 5: a `{}` body's members",
            kind.as_str()
        ))
    })
}

/// The body of `swap.rfq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rfq {
    /// The direction.
    pub dir: Dir,
    /// The identifier the owner pays from.
    pub from: String,
    /// The identifier the owner receives on.
    pub to: String,
    /// The amount asked about.
    pub amount_sat: Sats,
    /// When the owner stops waiting for an answer.
    pub respond_by: u64,
}

impl Rfq {
    /// Check the body's rules.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), BodyError> {
        check_edge(self.dir, &self.from, &self.to)
    }
}

/// The body of `swap.quote`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quote {
    /// The quote's ID, a UUID v4.
    pub quote_id: String,
    /// The RFQ's direction.
    pub dir: Dir,
    /// The RFQ's `from`.
    pub from: String,
    /// The RFQ's `to`.
    pub to: String,
    /// The RFQ's amount.
    pub amount_sat: Sats,
    /// The provider's service fee.
    pub service_fee_sat: Sats,
    /// The on-chain fee.
    pub onchain_fee_sat: Sats,
    /// `amount_sat + service_fee_sat + onchain_fee_sat`.
    pub total_sat: Sats,
    /// The rate the on-chain fee was priced at.
    pub fee_rate_sat_vb: u64,
    /// The lockup's timeout, in blocks after the contract.
    pub htlc_timeout_blocks: u64,
    /// Confirmations before the lockup counts.
    pub required_confirmations: u64,
    /// Seconds each side has to fund.
    pub fund_within_secs: u64,
    /// The lock profiles the provider offers.
    pub lock_profiles: Vec<LockProfile>,
    /// When the quote expires, in Unix seconds.
    pub valid_until: u64,
}

impl Quote {
    /// Check the body's own rules: its ID, its edge, and that the total adds up (swap spec
    /// Section 5). Checks against the RFQ and the bounds a wallet applies are
    /// [`Quote::check_answers`] and [`Quote::check_bounds`].
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), BodyError> {
        if !is_uuid_v4(&self.quote_id) {
            return bad("`quote_id` is not a lowercase UUID v4");
        }
        check_edge(self.dir, &self.from, &self.to)?;
        if self.lock_profiles.is_empty() {
            return bad("`lock_profiles` is empty");
        }
        let total = self
            .amount_sat
            .0
            .checked_add(self.service_fee_sat.0)
            .and_then(|t| t.checked_add(self.onchain_fee_sat.0));
        if total != Some(self.total_sat.0) {
            return bad("`total_sat` is not `amount_sat + service_fee_sat + onchain_fee_sat`");
        }
        Ok(())
    }

    /// Check the quote repeats the RFQ it answers: `from`, `to`, `dir` and `amount_sat`.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check_answers(&self, rfq: &Rfq) -> Result<(), BodyError> {
        if self.dir != rfq.dir
            || self.from != rfq.from
            || self.to != rfq.to
            || self.amount_sat != rfq.amount_sat
        {
            return bad("the quote's `dir`, `from`, `to` and `amount_sat` don't repeat the RFQ's");
        }
        Ok(())
    }

    /// The bounds a wallet holds a quote to (swap spec Section 5, Timeout and confirmation
    /// bounds), except the ones that need the expected confirmation time: `htlc_timeout_blocks`
    /// from 72 to 288, and at least 1 required confirmation, 2 on `bitcoin`, the network read
    /// from the quote's identifiers.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check_bounds(&self) -> Result<(), BodyError> {
        if !(72..=288).contains(&self.htlc_timeout_blocks) {
            return bad("`htlc_timeout_blocks` is outside 72 to 288");
        }
        let mainnet = [&self.from, &self.to]
            .iter()
            .any(|p| p.starts_with("btc-bitcoin-"));
        let min_conf = if mainnet { 2 } else { 1 };
        if self.required_confirmations < min_conf {
            return bad("`required_confirmations` is below the network's minimum");
        }
        Ok(())
    }
}

/// The body of `swap.commit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commit {
    /// The quote committed to.
    pub quote_id: String,
    /// The lock profile picked from the quote's.
    pub lock_profile: LockProfile,
    /// The payment hash, 32 bytes.
    pub payment_hash: String,
    /// The owner's reference, from which its per-commit keys derive.
    pub owner_ref: String,
    /// The owner's claim key: on a reverse swap only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_pubkey: Option<String>,
    /// The owner's refund key: on a submarine swap only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_pubkey: Option<String>,
    /// The invoice the provider pays: on a submarine swap only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoice: Option<String>,
}

impl Commit {
    /// The direction the commit's keys show: a claim key alone is reverse, a refund key and
    /// an invoice are submarine.
    pub fn dir(&self) -> Option<Dir> {
        match (&self.claim_pubkey, &self.refund_pubkey, &self.invoice) {
            (Some(_), None, None) => Some(Dir::Reverse),
            (None, Some(_), Some(_)) => Some(Dir::Submarine),
            _ => None,
        }
    }

    /// Check the body's own rules.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), BodyError> {
        if !is_uuid_v4(&self.quote_id) {
            return bad("`quote_id` is not a lowercase UUID v4");
        }
        if !is_hex(&self.payment_hash, 32) {
            return bad("`payment_hash` is not 32 bytes of lowercase hex");
        }
        if !is_owner_ref(&self.owner_ref) {
            return bad("`owner_ref` is not 1 to 63 bytes of printable ASCII");
        }
        let key = match self.dir() {
            Some(Dir::Reverse) => self.claim_pubkey.as_deref(),
            Some(Dir::Submarine) => self.refund_pubkey.as_deref(),
            None => {
                return bad("a commit has `claim_pubkey` alone, or `refund_pubkey` and `invoice`")
            }
        };
        if !key.is_some_and(is_compressed_pubkey) {
            return bad("the commit's key is not a compressed public key in lowercase hex");
        }
        Ok(())
    }

    /// The commit's fields fit the quote: its ID, a lock profile it offers, and the quote's
    /// direction. [`check_commit`] adds the hash chain.
    pub(crate) fn fits(&self, quote: &Quote) -> Result<(), BodyError> {
        if self.quote_id != quote.quote_id {
            return bad("the commit's `quote_id` is not the quote's");
        }
        if !quote.lock_profiles.contains(&self.lock_profile) {
            return bad("the commit's `lock_profile` is not one the quote offers");
        }
        if self.dir() != Some(quote.dir) {
            return bad("the commit's keys don't fit the quote's `dir`");
        }
        Ok(())
    }
}

/// The lockup a contract names (swap spec Section 5, `lock`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lock {
    /// The lockup's address.
    pub address: String,
    /// The witness script, in hex: `p2wsh` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// The swap tree: `taproot_boltz` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_tree: Option<Value>,
}

/// The body of `swap.contract`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    /// The commit's quote.
    pub quote_id: String,
    /// The provider's swap ID, a UUID v4.
    pub swap_id: String,
    /// The commit's lock profile.
    pub lock_profile: LockProfile,
    /// The lockup's amount.
    pub onchain_amount_sat: Sats,
    /// The lockup's timeout height.
    pub timeout_block_height: u64,
    /// The provider's key in the lockup.
    pub provider_pubkey: String,
    /// The lockup the provider built.
    pub lock: Lock,
    /// The hold invoice: on a reverse swap only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoice: Option<String>,
}

impl Contract {
    /// Check the body's own rules: its IDs, its key and its lock's shape for its profile.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), BodyError> {
        if !is_uuid_v4(&self.quote_id) || !is_uuid_v4(&self.swap_id) {
            return bad("`quote_id` or `swap_id` is not a lowercase UUID v4");
        }
        if !is_compressed_pubkey(&self.provider_pubkey) {
            return bad("`provider_pubkey` is not a compressed public key in lowercase hex");
        }
        let shaped = match self.lock_profile {
            LockProfile::P2wsh => {
                self.lock.swap_tree.is_none()
                    && self.lock.script.as_deref().is_some_and(|s| {
                        !s.is_empty()
                            && s.len() % 2 == 0
                            && s.bytes()
                                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                    })
            }
            LockProfile::TaprootBoltz => {
                self.lock.script.is_none()
                    && self.lock.swap_tree.as_ref().is_some_and(Value::is_object)
            }
        };
        if !shaped || self.lock.address.is_empty() {
            return bad("`lock` doesn't have the members of its lock profile");
        }
        Ok(())
    }

    /// The contract's fields fit the commit and the quote: `quote_id`, `lock_profile`, the
    /// on-chain amount for the direction, and a hold invoice on a reverse contract only.
    /// [`check_contract`] adds the hash chain.
    pub(crate) fn fits(&self, commit: &Commit, quote: &Quote) -> Result<(), BodyError> {
        commit.fits(quote)?;
        if self.quote_id != commit.quote_id || self.lock_profile != commit.lock_profile {
            return bad("the contract's `quote_id` or `lock_profile` is not the commit's");
        }
        let expected = match quote.dir {
            Dir::Reverse => quote.amount_sat,
            Dir::Submarine => quote.total_sat,
        };
        if self.onchain_amount_sat != expected {
            return bad("`onchain_amount_sat` is not the quote's amount for its direction");
        }
        if (quote.dir == Dir::Reverse) != self.invoice.is_some() {
            return bad("a reverse contract carries a hold invoice and a submarine one none");
        }
        Ok(())
    }
}

/// A message's body with what links it into a swap's chain: its `refs` and its hash
/// (Dispatch wire 1.5), the hash of its exact JSON bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chained<T> {
    /// The typed body.
    pub body: T,
    /// The sender identity (`from.identity`).
    pub from: [u8; 32],
    /// The recipient identity (`to`).
    pub to: [u8; 32],
    /// The message's `refs`.
    pub refs: Vec<[u8; 32]>,
    /// The message's hash.
    pub hash: [u8; 32],
}

/// A body that takes part in a swap's chain, and the kind it travels as.
pub trait ChainKind: for<'de> Deserialize<'de> {
    /// The kind whose body this is.
    const KIND: Kind;
}

impl ChainKind for Quote {
    const KIND: Kind = Kind::Quote;
}

impl ChainKind for Commit {
    const KIND: Kind = Kind::Commit;
}

impl ChainKind for Contract {
    const KIND: Kind = Kind::Contract;
}

impl<T: ChainKind> Chained<T> {
    /// Read a message of `T`'s kind from its exact JSON bytes: a quote from its frame's
    /// `message`, a commit or contract from its kept `msg`.
    ///
    /// # Errors
    ///
    /// The rule it breaks: not a strict message, another kind, or a body that fails its
    /// kind's checks ([`check_body`]).
    pub fn parse(json: &[u8]) -> Result<Self, BodyError> {
        let message = Message::parse(json, &[])
            .map_err(|_| BodyError("swap spec Section 5: not a strict JSON message".into()))?;
        if message.kind != T::KIND.as_str() {
            return bad("the message is not of the kind expected in the chain");
        }
        check_body(T::KIND, &message.body, json.len())?;
        Ok(Self {
            body: parse(&message.body, T::KIND)?,
            from: message.from.identity,
            to: message.to,
            refs: message.refs,
            hash: hash(json),
        })
    }
}

/// `reply` answers `to`: its `refs[0]` is `to`'s hash, and it goes back the way `to` came.
fn answers<T, U>(reply: &Chained<T>, to: &Chained<U>) -> bool {
    reply.refs.first() == Some(&to.hash) && reply.from == to.to && reply.to == to.from
}

/// Check a commit answers its quote (swap spec Sections 4.3 and 5): it is from the quote's
/// `to` (the owner) to the quote's sender (the provider), its `refs[0]` is the quote's hash,
/// and its fields fit the quote. A provider runs it before acting on a commit, and refuses a
/// commit that fails it with `invalid_request`.
///
/// # Errors
///
/// The rule it breaks.
pub fn check_commit(commit: &Chained<Commit>, quote: &Chained<Quote>) -> Result<(), BodyError> {
    if !answers(commit, quote) {
        return bad("the commit isn't from the quote's owner to its provider, or its `refs[0]` isn't the quote's hash");
    }
    commit.body.fits(&quote.body)
}

/// Check a contract before recording it, and so before funding anything (swap spec Section 5,
/// Checking a contract), as far as it goes without the chain's tip, an invoice decoder or the
/// lockup derivation: the hash chain (the contract's `refs[0]` is the commit's hash, the
/// commit's is the quote's), each message going back the way the one it answers came, and
/// the fields of [`check_commit`] and of the contract against both. The caller still checks the timeout against the tip, the invoice, and that `lock` is
/// the lockup it derived itself; Section 6 has every own app verify the kept messages too.
///
/// # Errors
///
/// The rule it breaks.
pub fn check_contract(
    contract: &Chained<Contract>,
    commit: &Chained<Commit>,
    quote: &Chained<Quote>,
) -> Result<(), BodyError> {
    if !answers(contract, commit) {
        return bad("the contract isn't from the commit's provider to its owner, or its `refs[0]` isn't the commit's hash");
    }
    check_commit(commit, quote)?;
    contract.body.fits(&commit.body, &quote.body)
}

/// The leg status in `swap.status` (swap spec Section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Not started, or the contract is being made.
    Pending,
    /// Funds are moving.
    InTransit,
    /// The owner got what it swapped for.
    Delivered,
    /// The owner's funds came back.
    Refunded,
    /// The swap failed.
    Failed,
    /// The provider couldn't deliver.
    DeliveryFailed,
}

/// The provider's swap state in `swap.status` (swap spec Section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Detail {
    /// The commit is admitted.
    Created,
    /// The lockup is waiting to confirm.
    LockupPending,
    /// The lockup has its confirmations.
    LockupConfirmed,
    /// The invoice is being paid.
    InvoicePending,
    /// The invoice is paid.
    InvoicePaid,
    /// The claim is waiting to confirm.
    ClaimPending,
    /// The lockup was claimed.
    Claimed,
    /// The lockup was refunded.
    Refunded,
    /// The swap expired.
    Expired,
    /// The swap failed.
    Failed,
}

/// The body of `swap.status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The quote.
    pub quote_id: String,
    /// The swap, a UUID v4.
    pub swap_id: String,
    /// The leg status.
    pub state: State,
    /// The provider's swap state.
    pub detail: Detail,
    /// A txid, in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Set once a reverse lockup has its confirmations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimable: Option<bool>,
    /// A submarine swap's preimage, from `invoice_paid` on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preimage: Option<String>,
    /// The first contract the provider sent, as the owner keeps it, answering a status request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<KeptMessage>,
}

impl Status {
    /// Check the body's own rules.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), BodyError> {
        if !is_uuid_v4(&self.quote_id) || !is_uuid_v4(&self.swap_id) {
            return bad("`quote_id` or `swap_id` is not a lowercase UUID v4");
        }
        if self.reference.as_deref().is_some_and(|r| !is_hex(r, 32)) {
            return bad("`reference` is not a txid");
        }
        if self.preimage.as_deref().is_some_and(|p| !is_hex(p, 32)) {
            return bad("`preimage` is not 32 bytes of lowercase hex");
        }
        if let Some(contract) = &self.contract {
            contract.check().map_err(BodyError)?;
        }
        Ok(())
    }
}

/// The body of `swap.status_request`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRequest {
    /// The quote asked about.
    pub quote_id: String,
}

/// The body of `swap.list_request`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRequest {
    /// The opaque `next` of the previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// The page size, 1 to 16; 10 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
}

impl ListRequest {
    /// The page size asked for.
    pub fn limit(&self) -> u64 {
        self.limit.unwrap_or(DEFAULT_LIST_LIMIT)
    }
}

/// One swap in `swap.list` (swap spec Section 5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedSwap {
    /// The quote.
    pub quote_id: String,
    /// The swap.
    pub swap_id: String,
    /// The direction.
    pub dir: Dir,
    /// The leg status.
    pub state: State,
    /// The provider's swap state.
    pub detail: Detail,
    /// The commit's `owner_ref`.
    pub owner_ref: String,
    /// The quote frame the owner got, base64url of its exact bytes.
    pub quote: String,
    /// The commit, as kept.
    pub commit: KeptMessage,
    /// The contract, as kept.
    pub contract: KeptMessage,
    /// A submarine swap's preimage, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preimage: Option<String>,
}

impl ListedSwap {
    /// Check one listed swap's members (swap spec Section 5, `swap.list`): its IDs, its
    /// `owner_ref`, a base64url quote frame, kept messages as objects, and a preimage only on
    /// a submarine swap.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), BodyError> {
        if !is_uuid_v4(&self.quote_id) || !is_uuid_v4(&self.swap_id) {
            return bad("a listed swap's `quote_id` or `swap_id` is not a lowercase UUID v4");
        }
        if !is_owner_ref(&self.owner_ref) {
            return bad("a listed swap's `owner_ref` is not 1 to 63 bytes of printable ASCII");
        }
        if self.quote.is_empty() || pubky_dispatch_core::enc::unb64(&self.quote).is_err() {
            return bad("a listed swap's `quote` is not base64url");
        }
        self.commit.check().map_err(BodyError)?;
        self.contract.check().map_err(BodyError)?;
        match (&self.preimage, self.dir) {
            (None, _) => Ok(()),
            (Some(p), Dir::Submarine) if is_hex(p, 32) => Ok(()),
            _ => bad("a listed swap's `preimage` is not 32 bytes of hex on a submarine swap"),
        }
    }
}

/// The body of `swap.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct List {
    /// The page, newest first.
    pub swaps: Vec<ListedSwap>,
    /// The cursor for the next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// A refusal code (swap spec Section 5). A wallet acts on the code, never on `reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum RefusalCode {
    NotFound,
    AccessDenied,
    UnsupportedRoute,
    AmountBelowMinimum,
    AmountAboveMaximum,
    LiquidityUnavailable,
    RateLimited,
    PricingUnavailable,
    QuoteExpired,
    InvalidDestination,
    InvalidRequest,
    UnsupportedProtocol,
    InternalError,
    Busy,
    IdentityUnconfirmed,
    RetentionExpired,
}

impl RefusalCode {
    /// Whether a refusal of a commit with this code shows the commit made no swap, so it goes
    /// into the record's `refusal` (swap spec Section 6). After any other, the owner asks
    /// with `swap.status_request`.
    pub fn made_no_swap(self) -> bool {
        matches!(
            self,
            RefusalCode::LiquidityUnavailable
                | RefusalCode::RateLimited
                | RefusalCode::AccessDenied
                | RefusalCode::Busy
                | RefusalCode::InvalidDestination
        )
    }
}

/// The body of `swap.refusal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    /// What went wrong.
    pub code: RefusalCode,
    /// Text for people.
    pub reason: String,
}

/// Check a body of `kind`, `msg_len` being the message's JSON bytes: the size cap of the
/// small kinds and each kind's own rules (swap spec Section 5).
///
/// # Errors
///
/// The rule the body breaks.
pub fn check_body(kind: Kind, body: &Map<String, Value>, msg_len: usize) -> Result<(), BodyError> {
    if kind.is_small() && msg_len > MAX_SMALL_MESSAGE {
        return bad("a commit, contract, refusal or request is over 6,144 bytes");
    }
    match kind {
        Kind::Rfq => parse::<Rfq>(body, kind)?.check(),
        Kind::Quote => parse::<Quote>(body, kind)?.check(),
        Kind::Commit => parse::<Commit>(body, kind)?.check(),
        Kind::Contract => parse::<Contract>(body, kind)?.check(),
        Kind::Status => parse::<Status>(body, kind)?.check(),
        Kind::StatusRequest => {
            let request = parse::<StatusRequest>(body, kind)?;
            if is_uuid_v4(&request.quote_id) {
                Ok(())
            } else {
                bad("`quote_id` is not a lowercase UUID v4")
            }
        }
        Kind::ListRequest => {
            let request = parse::<ListRequest>(body, kind)?;
            if (1..=MAX_LIST_LIMIT).contains(&request.limit()) {
                Ok(())
            } else {
                bad("`limit` is outside 1 to 16")
            }
        }
        Kind::List => {
            let list = parse::<List>(body, kind)?;
            if list.swaps.len() as u64 > MAX_LIST_LIMIT {
                return bad("a `swap.list` page holds more than 16 swaps");
            }
            list.swaps.iter().try_for_each(ListedSwap::check)
        }
        Kind::Refusal => parse::<Refusal>(body, kind).map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const QID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const SID: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    const KEY: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const HASH: &str = "8ad1e5f1d0b8f5a39a4e1f0a6b7e4f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f70";

    fn body(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }

    fn rfq() -> Value {
        json!({"dir": "reverse", "from": LIGHTNING, "to": "btc-regtest-p2wpkh", "amount_sat": "20000", "respond_by": 1_800_000_000u64})
    }

    fn quote() -> Value {
        json!({"quote_id": QID, "dir": "reverse", "from": LIGHTNING, "to": "btc-regtest-p2wpkh",
            "amount_sat": "20000", "service_fee_sat": "150", "onchain_fee_sat": "558", "total_sat": "20708",
            "fee_rate_sat_vb": 2, "htlc_timeout_blocks": 144, "required_confirmations": 1,
            "fund_within_secs": 600, "lock_profiles": ["p2wsh"], "valid_until": 1_800_000_300u64})
    }

    fn commit() -> Value {
        json!({"quote_id": QID, "lock_profile": "p2wsh", "payment_hash": HASH,
            "owner_ref": "bitkit-swap-v4:abc", "claim_pubkey": KEY})
    }

    fn contract() -> Value {
        json!({"quote_id": QID, "swap_id": SID, "lock_profile": "p2wsh", "onchain_amount_sat": "20000",
            "timeout_block_height": 1000, "provider_pubkey": KEY,
            "lock": {"address": "bcrt1qexample", "script": "63a820"}, "invoice": "lnbcrt207080n1example"})
    }

    fn typed<T: for<'de> Deserialize<'de>>(v: Value) -> T {
        serde_json::from_value(v).expect("fixture parses")
    }

    #[test]
    fn test_kinds_names_round_trip() {
        for kind in Kind::ALL {
            assert_eq!(Kind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(Kind::parse("swap.other"), None);
    }

    #[test]
    fn test_kinds_quote_endpoint_kinds_stay_off_the_dispatch() {
        assert!(!Kind::Rfq.on_dispatch());
        assert!(!Kind::Quote.on_dispatch());
        assert!(Kind::Commit.on_dispatch());
        assert!(Kind::Refusal.on_dispatch());
    }

    #[test]
    fn test_kinds_senders_follow_the_scope_table() {
        assert_eq!(Kind::Commit.sender(), SwapScope::Swap);
        assert_eq!(Kind::Contract.sender(), SwapScope::SwapProvide);
        assert_eq!(Kind::Contract.recipient(), SwapScope::Swap);
    }

    #[test]
    fn test_kinds_sats_take_only_canonical_integer_strings() {
        assert_eq!(parse_sats("0"), Some(Sats(0)));
        assert_eq!(parse_sats("251200"), Some(Sats(251_200)));
        for text in ["", "01", "-1", "1.5", " 1", "18446744073709551616"] {
            assert_eq!(parse_sats(text), None, "{text}");
        }
    }

    #[test]
    fn test_kinds_uuid_must_be_lowercase_v4() {
        assert!(is_uuid_v4(QID));
        assert_eq!(uuid_bytes(QID).map(|b| b[0]), Some(0x0f));
        assert!(!is_uuid_v4(&QID.to_uppercase()));
        assert!(!is_uuid_v4("0f8fad5b-d9cb-169f-a165-70867728950e"));
        assert!(!is_uuid_v4("0f8fad5bd9cb469fa16570867728950e"));
    }

    #[test]
    fn test_kinds_owner_ref_is_short_printable_ascii() {
        assert!(is_owner_ref("bitkit-swap-v4:abc"));
        assert!(!is_owner_ref(""));
        assert!(!is_owner_ref(&"a".repeat(64)));
        assert!(!is_owner_ref("tab\there"));
    }

    #[test]
    fn test_kinds_rfq_edge_must_fit_dir() {
        assert_eq!(check_body(Kind::Rfq, &body(rfq()), 0), Ok(()));
        let mut wrong = rfq();
        wrong["dir"] = json!("submarine");
        assert!(check_body(Kind::Rfq, &body(wrong), 0).is_err());
        let mut p2wsh = rfq();
        p2wsh["to"] = json!("btc-bitcoin-p2wsh");
        assert!(check_body(Kind::Rfq, &body(p2wsh), 0).is_err());
    }

    #[test]
    fn test_kinds_quote_total_must_add_up() {
        assert_eq!(check_body(Kind::Quote, &body(quote()), 0), Ok(()));
        let mut off = quote();
        off["total_sat"] = json!("20709");
        assert!(check_body(Kind::Quote, &body(off), 0).is_err());
    }

    #[test]
    fn test_kinds_quote_must_repeat_the_rfq() {
        let q: Quote = typed(quote());
        assert_eq!(q.check_answers(&typed(rfq())), Ok(()));
        let mut other = rfq();
        other["amount_sat"] = json!("30000");
        assert!(q.check_answers(&typed(other)).is_err());
    }

    #[test]
    fn test_kinds_quote_bounds() {
        let q: Quote = typed(quote());
        assert_eq!(q.check_bounds(), Ok(()));
        let mut mainnet = quote();
        mainnet["to"] = json!("btc-bitcoin-p2wpkh");
        assert!(
            typed::<Quote>(mainnet).check_bounds().is_err(),
            "one confirmation is too few on bitcoin"
        );
        let mut short = quote();
        short["htlc_timeout_blocks"] = json!(71);
        assert!(typed::<Quote>(short).check_bounds().is_err());
    }

    #[test]
    fn test_kinds_commit_keys_pick_the_direction() {
        let c: Commit = typed(commit());
        assert_eq!(c.dir(), Some(Dir::Reverse));
        assert_eq!(c.check(), Ok(()));
        let mut both = commit();
        both["refund_pubkey"] = json!(KEY);
        assert!(check_body(Kind::Commit, &body(both), 0).is_err());
    }

    #[test]
    fn test_kinds_commit_must_fit_its_quote() {
        let q: Quote = typed(quote());
        assert_eq!(typed::<Commit>(commit()).fits(&q), Ok(()));
        let mut taproot = commit();
        taproot["lock_profile"] = json!("taproot_boltz");
        assert!(typed::<Commit>(taproot).fits(&q).is_err());
    }

    #[test]
    fn test_kinds_small_kinds_are_capped() {
        assert_eq!(
            check_body(Kind::Commit, &body(commit()), MAX_SMALL_MESSAGE),
            Ok(())
        );
        assert!(check_body(Kind::Commit, &body(commit()), MAX_SMALL_MESSAGE + 1).is_err());
        assert_eq!(
            check_body(Kind::Quote, &body(quote()), MAX_SMALL_MESSAGE + 1),
            Ok(())
        );
    }

    const OWNER: [u8; 32] = [10; 32];
    const PROVIDER: [u8; 32] = [11; 32];

    /// A message of the chain, `tag` its hash, from `from` to the other side.
    fn chained<T>(body: T, refs: Vec<[u8; 32]>, tag: u8, from: [u8; 32]) -> Chained<T> {
        let to = if from == OWNER { PROVIDER } else { OWNER };
        Chained {
            body,
            from,
            to,
            refs,
            hash: [tag; 32],
        }
    }

    #[test]
    fn test_kinds_contract_chain_must_link_quote_commit_contract() {
        let q = chained(typed::<Quote>(quote()), vec![], 1, PROVIDER);
        let c = chained(typed::<Commit>(commit()), vec![[1; 32]], 2, OWNER);
        let k = chained(typed::<Contract>(contract()), vec![[2; 32]], 3, PROVIDER);
        assert_eq!(check_contract(&k, &c, &q), Ok(()));
        let to_other_commit = chained(typed::<Contract>(contract()), vec![[9; 32]], 3, PROVIDER);
        assert!(check_contract(&to_other_commit, &c, &q).is_err());
        let to_other_quote = chained(typed::<Commit>(commit()), vec![[9; 32]], 2, OWNER);
        assert!(check_commit(&to_other_quote, &q).is_err());
        assert!(check_contract(&k, &to_other_quote, &q).is_err());
    }

    #[test]
    fn test_kinds_chain_binds_the_quotes_owner_and_provider() {
        let q = chained(typed::<Quote>(quote()), vec![], 1, PROVIDER);
        let mut c = chained(typed::<Commit>(commit()), vec![[1; 32]], 2, OWNER);
        assert_eq!(check_commit(&c, &q), Ok(()));
        c.from = [12; 32];
        assert!(
            check_commit(&c, &q).is_err(),
            "a commit from another identity"
        );
        let c = chained(typed::<Commit>(commit()), vec![[1; 32]], 2, OWNER);
        let mut k = chained(typed::<Contract>(contract()), vec![[2; 32]], 3, PROVIDER);
        k.to = [12; 32];
        assert!(
            check_contract(&k, &c, &q).is_err(),
            "a contract to another identity"
        );
    }

    #[test]
    fn test_kinds_chain_checks_the_bodies_too() {
        let q = chained(typed::<Quote>(quote()), vec![], 1, PROVIDER);
        let mut other = commit();
        other["quote_id"] = json!(SID);
        let c = chained(typed::<Commit>(other), vec![[1; 32]], 2, OWNER);
        assert!(
            check_commit(&c, &q).is_err(),
            "a commit for another quote ID"
        );
        let c = chained(typed::<Commit>(commit()), vec![[1; 32]], 2, OWNER);
        let mut total = contract();
        total["onchain_amount_sat"] = json!("20708");
        let k = chained(typed::<Contract>(total), vec![[2; 32]], 3, PROVIDER);
        assert!(
            check_contract(&k, &c, &q).is_err(),
            "a contract for another amount"
        );
    }

    #[test]
    fn test_kinds_chained_reads_refs_and_hash_from_the_message() {
        use pubky_dispatch_core::message::Sender;
        let sender = Sender {
            identity: [3; 32],
            app_id: [4; 16],
        };
        let json = Message::new(
            "swap.commit",
            sender,
            [5; 32],
            1_700_000_000_000,
            vec![[1; 32]],
            body(commit()),
        )
        .and_then(|m| m.to_json())
        .expect("message");
        let read = Chained::<Commit>::parse(&json).expect("parses");
        assert_eq!(read.refs, vec![[1; 32]]);
        assert_eq!(read.hash, hash(&json));
        assert_eq!((read.from, read.to), ([3; 32], [5; 32]));
        assert!(Chained::<Contract>::parse(&json).is_err());
        // A `swap.contract` whose body is a valid commit is still not a commit.
        let json = Message::new(
            "swap.contract",
            sender,
            [5; 32],
            1_700_000_000_000,
            vec![[1; 32]],
            body(commit()),
        )
        .and_then(|m| m.to_json())
        .expect("message");
        assert!(Chained::<Commit>::parse(&json).is_err());
        let mut bad = commit();
        bad["owner_ref"] = json!("");
        let json = Message::new(
            "swap.commit",
            sender,
            [5; 32],
            1_700_000_000_000,
            vec![[1; 32]],
            body(bad),
        )
        .and_then(|m| m.to_json())
        .expect("message");
        assert!(Chained::<Commit>::parse(&json).is_err());
    }

    #[test]
    fn test_kinds_contract_lock_must_match_its_profile() {
        assert_eq!(check_body(Kind::Contract, &body(contract()), 0), Ok(()));
        let mut tree = contract();
        tree["lock"] = json!({"address": "bcrt1qexample", "swap_tree": {}});
        assert!(check_body(Kind::Contract, &body(tree), 0).is_err());
    }

    #[test]
    fn test_kinds_contract_must_answer_commit_and_quote() {
        let (q, c): (Quote, Commit) = (typed(quote()), typed(commit()));
        assert_eq!(typed::<Contract>(contract()).fits(&c, &q), Ok(()));
        let mut total = contract();
        total["onchain_amount_sat"] = json!("20708");
        assert!(typed::<Contract>(total).fits(&c, &q).is_err());
        let mut no_invoice = contract();
        no_invoice.as_object_mut().map(|m| m.remove("invoice"));
        assert!(typed::<Contract>(no_invoice).fits(&c, &q).is_err());
    }

    #[test]
    fn test_kinds_status_checks_its_hex_members() {
        let ok = json!({"quote_id": QID, "swap_id": SID, "state": "in_transit", "detail": "lockup_pending", "reference": HASH});
        assert_eq!(check_body(Kind::Status, &body(ok.clone()), 0), Ok(()));
        let mut bad_ref = ok;
        bad_ref["reference"] = json!("xyz");
        assert!(check_body(Kind::Status, &body(bad_ref), 0).is_err());
    }

    #[test]
    fn test_kinds_list_request_limit_bounds() {
        assert_eq!(check_body(Kind::ListRequest, &body(json!({})), 0), Ok(()));
        assert_eq!(
            check_body(Kind::ListRequest, &body(json!({"limit": 16})), 0),
            Ok(())
        );
        assert!(check_body(Kind::ListRequest, &body(json!({"limit": 0})), 0).is_err());
        assert!(check_body(Kind::ListRequest, &body(json!({"limit": 17})), 0).is_err());
    }

    fn kept() -> Value {
        serde_json::to_value(crate::record::tests::real_kept()).expect("serializes")
    }

    fn listed() -> Value {
        json!({"quote_id": QID, "swap_id": SID, "dir": "submarine", "state": "delivered",
            "detail": "invoice_paid", "owner_ref": "bitkit-swap-v4:abc", "quote": "eyJ2IjoxfQ",
            "commit": kept(), "contract": kept(), "preimage": HASH})
    }

    #[test]
    fn test_kinds_list_entries_are_checked() {
        assert_eq!(
            check_body(Kind::List, &body(json!({"swaps": [listed()]})), 0),
            Ok(())
        );
        let mut reverse = listed();
        reverse["dir"] = json!("reverse");
        assert!(check_body(Kind::List, &body(json!({"swaps": [reverse]})), 0).is_err());
        let mut bad_id = listed();
        bad_id["swap_id"] = json!("x");
        assert!(check_body(Kind::List, &body(json!({"swaps": [bad_id]})), 0).is_err());
        let many: Vec<Value> = (0..17).map(|_| listed()).collect();
        assert!(check_body(Kind::List, &body(json!({"swaps": many})), 0).is_err());
    }

    #[test]
    fn test_kinds_status_request_needs_a_quote_id() {
        assert_eq!(
            check_body(Kind::StatusRequest, &body(json!({"quote_id": QID})), 0),
            Ok(())
        );
        assert!(check_body(Kind::StatusRequest, &body(json!({"quote_id": "q"})), 0).is_err());
    }

    #[test]
    fn test_kinds_refusal_codes_parse_and_unknown_fails() {
        assert_eq!(
            check_body(
                Kind::Refusal,
                &body(json!({"code": "identity_unconfirmed", "reason": "x"})),
                0
            ),
            Ok(())
        );
        assert!(check_body(
            Kind::Refusal,
            &body(json!({"code": "pending", "reason": "x"})),
            0
        )
        .is_err());
    }

    #[test]
    fn test_kinds_unknown_members_are_ignored() {
        let mut extra = rfq();
        extra["future"] = json!(1);
        assert_eq!(check_body(Kind::Rfq, &body(extra), 0), Ok(()));
    }
}

//! A swap's record in `swap.swaps` and the merge of two of its versions (swap spec Section 6).
//!
//! Every write is compare-and-swap on the version read. On `409 conflict` the app merges its
//! change into the stored record with [`merge_change`], saying whether it brings a status,
//! and writes again. The members that decide
//! whether anything was or can be funded are set once or, once `true`, never change.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use pubky_dispatch_core::enc::{app_id_decode, b64, hash, unb64, unb64_array};
use pubky_dispatch_core::message::Message;
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_core::time::parse_rfc3339;

use crate::kinds::{Detail, Dir, LockProfile, Sats, State};

/// A Dispatch message as the owner keeps it (swap spec Section 6, Kept messages): the sender
/// app, the signature and the exact JSON bytes in base64url, the sender's certificate in the
/// Dispatch's carrying form, and the Dispatch's acceptance time, null on the owner's own
/// commit before it is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptMessage {
    /// The sender app ID.
    pub app_id: String,
    /// The signature, base64url.
    pub sig: String,
    /// The message's exact JSON bytes, base64url.
    pub msg: String,
    /// The sender's certificate (Dispatch wire 2.2).
    pub cert: Value,
    /// When the Dispatch accepted it (Dispatch wire 1.6).
    pub accepted_at: Option<String>,
}

impl KeptMessage {
    /// Check the kept form's shape (swap spec Section 6, Kept messages): an App ID, a
    /// 64-byte signature in base64url, a strict JSON message from that app in base64url, a
    /// certificate in the Dispatch's carrying form with base64url parts, and an acceptance time
    /// in the Dispatch's format. Verifying it is the reader's, historically.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), String> {
        let app_id = app_id_decode(&self.app_id).ok();
        let message = unb64(&self.msg)
            .ok()
            .and_then(|m| Message::parse(&m, &[]).ok());
        let cert = serde_json::from_value::<SignedDoc>(self.cert.clone()).ok();
        let shaped = app_id.is_some()
            && message.is_some_and(|m| Some(m.from.app_id) == app_id)
            && unb64_array::<64>(&self.sig).is_ok()
            && cert.is_some_and(|c| c.body_bytes().is_ok() && c.sig_bytes().is_ok())
            && self
                .accepted_at
                .as_deref()
                .is_none_or(|at| parse_rfc3339(at).is_ok());
        if shaped {
            Ok(())
        } else {
            Err("swap spec Section 6: a kept message doesn't have the kept form".into())
        }
    }
}

/// The kept refusal that ends a swap with no contract (swap spec Section 6, `refusal`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptRefusal {
    /// The kept `swap.refusal`.
    pub message: KeptMessage,
    /// The kept `swap.status_request` a `not_found` answers; null for a refusal of the commit.
    pub request: Option<KeptMessage>,
}

/// The lockup the owner derived and recorded with the contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lockup {
    /// The lockup's address.
    pub address: String,
    /// Its lock profile.
    pub lock_profile: LockProfile,
    /// Its amount.
    pub amount_sat: Sats,
    /// Its timeout height.
    pub timeout_block_height: u64,
}

/// Transactions seen for the swap, each kept once seen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observed {
    /// The lockup's txid; a submarine funder commits it before broadcasting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funding_txid: Option<String>,
    /// The claim's txid, committed before a reverse claim is broadcast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_txid: Option<String>,
}

/// The payee's exact output, a hint checked against the payee's endpoint before use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayTo {
    /// The payee's address.
    pub address: String,
    /// The exact amount.
    pub amount_sat: Sats,
}

/// The Paykit attempt a swap pays, if any (swap spec Section 6, `paykit`). `attempt_id` null
/// marks a record the user said pays no Paykit request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaykitLink {
    /// The Paykit attempt, base64url of 16 bytes.
    pub attempt_id: Option<String>,
    /// The claim key of the obligation it pays, base64url of 32 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_key: Option<String>,
    /// The payee's exact output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_to: Option<PayTo>,
}

/// What a compacted record keeps of the members compaction removes (swap spec Section 6,
/// Final, then compacted): their hashes, and what a late lockup still needs. Each hash is
/// base64url of the Dispatch hash of the exact bytes: the quote frame's, and each kept
/// message's JSON bytes (`msg`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compacted {
    /// The quote frame's hash.
    pub quote: String,
    /// The commit's hash.
    pub commit: String,
    /// The contract's hash, null when none was recorded.
    pub contract: Option<String>,
    /// The refusal's hash, null when none was recorded.
    pub refusal: Option<String>,
    /// The quote's `valid_until`.
    pub valid_until: u64,
    /// The quote's amount.
    pub amount_sat: Sats,
    /// The commit's payment hash.
    pub payment_hash: String,
    /// The contract's provider key, null with no contract.
    pub provider_pubkey: Option<String>,
    /// The contract's lock, null with no contract.
    pub lock: Option<Value>,
}

/// A swap's record (swap spec Section 6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapRecord {
    /// The record version, 1.
    pub v: u32,
    /// The provider's identity.
    pub provider: String,
    /// The direction.
    pub dir: Dir,
    /// The quote.
    pub quote_id: String,
    /// The quote frame without `invite`, base64url; removed by compaction.
    #[serde(default)]
    pub quote: Option<String>,
    /// When the quote was checked.
    #[serde(default)]
    pub quote_checked_at: Option<String>,
    /// The kept commit; removed by compaction.
    #[serde(default)]
    pub commit: Option<KeptMessage>,
    /// The kept contract; removed by compaction.
    #[serde(default)]
    pub contract: Option<KeptMessage>,
    /// Whether the contract was recovered after a provider loss; absent until the contract
    /// is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered: Option<bool>,
    /// The provider's swap ID.
    #[serde(default)]
    pub swap_id: Option<String>,
    /// The lockup the owner derived.
    #[serde(default)]
    pub lockup: Option<Lockup>,
    /// The leg status of the latest `swap.status`.
    #[serde(default)]
    pub state: Option<State>,
    /// The provider's swap state of the latest `swap.status`.
    #[serde(default)]
    pub detail: Option<Detail>,
    /// The acceptance time of the `swap.status` that set `state` (Dispatch wire 1.6).
    #[serde(default)]
    pub state_at: Option<String>,
    /// The commit's `owner_ref`.
    pub owner_ref: String,
    /// Transactions seen.
    #[serde(default, deserialize_with = "nullable")]
    pub observed: Observed,
    /// Set by compaction.
    #[serde(default)]
    pub compacted: Option<Compacted>,
    /// A submarine swap's preimage, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preimage: Option<String>,
    /// The kept refusal; removed by compaction.
    #[serde(default)]
    pub refusal: Option<KeptRefusal>,
    /// The owner may have funded the swap.
    #[serde(default, deserialize_with = "nullable")]
    pub funding_started: bool,
    /// The funder stopped before funding, or past the timeout nothing can fund it any more.
    #[serde(default, deserialize_with = "nullable")]
    pub unfunded: bool,
    /// Set with `unfunded` past the timeout: nothing can pay the payee any more.
    #[serde(default, deserialize_with = "nullable")]
    pub timed_out: bool,
    /// A reverse swap's Lightning payment failed back.
    #[serde(default, deserialize_with = "nullable")]
    pub failed_back: bool,
    /// The user confirmed a swap uploaded after a provider loss never ran.
    #[serde(default, deserialize_with = "nullable")]
    pub user_resolved: bool,
    /// The record was filled from an upload after a provider loss.
    #[serde(default, deserialize_with = "nullable")]
    pub uploaded: bool,
    /// The Paykit attempt the swap pays.
    #[serde(default)]
    pub paykit: Option<PaykitLink>,
    /// When the swap became final.
    #[serde(default)]
    pub final_at: Option<String>,
    /// Members this version doesn't know, kept as read so a write never drops what a later
    /// version added.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A member whose `null` reads as its default, as a missing optional member does (Dispatch
/// wire 1.1).
fn nullable<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Option::unwrap_or_default)
}

impl SwapRecord {
    /// Whether a contract was recorded, in full or as a compacted hash.
    pub fn holds_contract(&self) -> bool {
        self.contract.is_some()
            || self
                .compacted
                .as_ref()
                .is_some_and(|c| c.contract.is_some())
    }

    /// Whether a refusal was recorded, in full or as a compacted hash.
    pub fn holds_refusal(&self) -> bool {
        self.refusal.is_some() || self.compacted.as_ref().is_some_and(|c| c.refusal.is_some())
    }

    /// Whether funding may have started: `funding_started` on a reverse swap, a recorded
    /// lockup txid on a submarine one (swap spec Section 6, `funding_started`). A record
    /// filled from an upload or rebuilt after a provider loss proves nothing by their absence,
    /// so it may always have started: one holding `uploaded` or `recovered: true`, or whose
    /// current version is an upload not yet written over, which only the Dispatch's record
    /// metadata shows, so the caller passes it as `upload_is_current`.
    pub fn funding_may_have_started(&self, upload_is_current: bool) -> bool {
        if upload_is_current || self.uploaded || self.recovered == Some(true) {
            return true;
        }
        match self.dir {
            Dir::Reverse => self.funding_started,
            Dir::Submarine => self.observed.funding_txid.is_some(),
        }
    }
}

/// A compacted hash: base64url of the Dispatch hash (Dispatch wire 1.5) of the exact bytes.
fn hash_text(bytes: &[u8]) -> String {
    b64(&hash(bytes))
}

/// `record` as written before its compaction: the compaction's hashes stand for messages the
/// record no longer holds, so only the compaction goes.
fn without_compaction(record: &SwapRecord) -> SwapRecord {
    SwapRecord {
        compacted: None,
        ..record.clone()
    }
}

/// The compacted hash of a quote frame, from its base64url text.
fn frame_hash(frame: &str) -> Option<String> {
    unb64(frame).ok().map(|bytes| hash_text(&bytes))
}

/// The compacted hash of a kept message: its message JSON bytes.
fn kept_hash(kept: &KeptMessage) -> Option<String> {
    unb64(&kept.msg).ok().map(|bytes| hash_text(&bytes))
}

/// Whether the full messages `side` holds are the ones `compacted` hashed: a different
/// quote, commit or contract is a change to a set-once member. A contract the compaction has
/// none of is the caller's to judge, and a message whose bytes don't decode matches nothing.
fn full_side_matches(side: &SwapRecord, compacted: &Compacted) -> Result<(), SetOnceConflict> {
    let differs = |h: Option<String>, want: &String| h.as_ref() != Some(want);
    let quote = side.quote.as_deref();
    if quote.is_some_and(|q| differs(frame_hash(q), &compacted.quote)) {
        return Err(SetOnceConflict("quote"));
    }
    let commit = side.commit.as_ref();
    if commit.is_some_and(|k| differs(kept_hash(k), &compacted.commit)) {
        return Err(SetOnceConflict("commit"));
    }
    if let (Some(kept), Some(want)) = (&side.contract, &compacted.contract) {
        if differs(kept_hash(kept), want) {
            return Err(SetOnceConflict("contract"));
        }
    }
    Ok(())
}

/// A merge that would change a member set once. The app doesn't apply the write: it stops
/// acting on the swap and tells the user (swap spec Section 6, Several devices).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetOnceConflict(pub &'static str);

impl std::fmt::Display for SetOnceConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "swap spec Section 6: a write would change `{}`, which is set once",
            self.0
        )
    }
}

impl std::error::Error for SetOnceConflict {}

fn once<T: Clone + PartialEq>(
    member: &'static str,
    stored: &Option<T>,
    mine: &Option<T>,
) -> Result<Option<T>, SetOnceConflict> {
    match (stored, mine) {
        (Some(a), Some(b)) if a != b => Err(SetOnceConflict(member)),
        (Some(a), _) => Ok(Some(a.clone())),
        (None, b) => Ok(b.clone()),
    }
}

fn same<T: PartialEq>(member: &'static str, stored: &T, mine: &T) -> Result<(), SetOnceConflict> {
    if stored == mine {
        Ok(())
    } else {
        Err(SetOnceConflict(member))
    }
}

/// Merge `mine`, the app's change, into `stored`, the record a `409 conflict` carried (swap
/// spec Section 6, Several devices):
///
/// - the set-once members keep their value, and a change to one is a [`SetOnceConflict`];
///   compaction alone removes `quote`, `commit`, `contract` and `refusal`, so a compacted side
///   makes the result compacted;
/// - a full side merged with a compacted one must hold the messages the compaction hashed
///   (a message whose bytes don't decode matches nothing), save that another device's
///   refusal beside a stored compaction gives way to the stored one; a record without a
///   contract that holds `user_resolved` is never compacted;
/// - `refusal`, once set, keeps the stored one, and counts only while no contract is
///   recorded, so one arriving after the contract is not added; `final_at` keeps the stored
///   one only, and none when the merge adds a contract, or evidence that rules out a stored
///   timeout pair; the app sets it again once it re-reads the merged record and every
///   condition holds; a compacted result keeps either side's `final_at`, and a compaction
///   merged onto a record that isn't final, that this merge makes not final, that holds
///   another `final_at`, or that holds a refusal the compaction has none of, is stale and
///   dropped: the merge keeps the stored messages; a stale one that hashed another quote,
///   commit or contract than the stored one still conflicts on that member, and one holding
///   a contract the stored record lacks, or the only refusal of a swap with no contract, is
///   a [`SetOnceConflict`] on `compacted`;
/// - `funding_started`, `uploaded`, `unfunded`, `failed_back` and `user_resolved`, once
///   `true`, stay `true`; `timed_out` too, but never joins an `unfunded` set without it, and
///   the post-timeout `unfunded` and `timed_out` pair is dropped over evidence that rules
///   it out (a funding txid, save the same one on a reverse swap; a claim txid on a reverse
///   swap; a preimage on a submarine one; `uploaded` or `recovered: true`, on either side);
/// - members this version doesn't know are kept, the stored value first;
/// - `state` and `detail` come from the later `state_at`, the written record's on the same
///   one, so `mine` must carry a status only when it brings a new one ([`merge_change`]);
/// - each txid in `observed` is kept once seen, the stored one first; a replaced transaction
///   giving way to the one that confirmed is the caller's, which knows the chain; `preimage`
///   is set once.
///
/// # Errors
///
/// [`SetOnceConflict`] naming the member.
pub fn merge(stored: &SwapRecord, mine: &SwapRecord) -> Result<SwapRecord, SetOnceConflict> {
    same("v", &stored.v, &mine.v)?;
    same("provider", &stored.provider, &mine.provider)?;
    same("dir", &stored.dir, &mine.dir)?;
    same("quote_id", &stored.quote_id, &mine.quote_id)?;
    same("owner_ref", &stored.owner_ref, &mine.owner_ref)?;
    // A write that brings `uploaded` or `recovered: true` the other side lacks: an upload
    // gets its flag from the first write over it, so the flag can arrive with that write.
    let doubts = |side: &SwapRecord, other: &SwapRecord| {
        side.uploaded && !other.uploaded
            || side.recovered == Some(true) && other.recovered.is_none()
    };
    // Evidence the other way of a stored timeout pair: its flags stay `true`, but the swap
    // may have been funded or claimed after all, so it isn't final.
    let new_evidence = |side: &SwapRecord, other: &SwapRecord| match side.dir {
        Dir::Reverse => {
            side.observed.funding_txid.is_some()
                && side.observed.funding_txid != other.observed.funding_txid
                || side.observed.claim_txid.is_some()
                    && side.observed.claim_txid != other.observed.claim_txid
        }
        Dir::Submarine => {
            side.observed.funding_txid.is_some()
                && side.observed.funding_txid != other.observed.funding_txid
                || side.preimage.is_some() && other.preimage.is_none()
        }
    };
    let contradicts_pair =
        stored.unfunded && stored.timed_out && (new_evidence(mine, stored) || doubts(mine, stored));
    // A compaction is written only on a final swap (Section 6). One onto a stored record
    // that isn't final, that is final at another time, that this merge's evidence makes not
    // final, or that holds a refusal the compaction has none of, was prepared before the
    // swap changed: before a late lockup, contract or refusal reached the stored record. It
    // is dropped, and the merge goes on with the stored messages. Staleness explains a
    // message the compaction never saw, never two different ones, so those conflict first.
    // Dropping one that holds a contract the stored record lacks, or the only refusal of a
    // swap with no contract, would lose it, so that one conflicts too.
    // Two times are the same `final_at` only when both read as the same instant.
    let time = |at: &Option<String>| at.as_deref().and_then(|s| parse_rfc3339(s).ok());
    let compacts = stored.compacted.is_none() && mine.compacted.is_some();
    if let Some(c) = mine.compacted.as_ref().filter(|_| compacts) {
        full_side_matches(stored, c)?;
        if c.contract.is_some() && stored.contract.is_none() {
            return Err(SetOnceConflict("compacted"));
        }
        let other_final = mine.final_at.is_some() && time(&mine.final_at) != time(&stored.final_at);
        let late_refusal = stored.refusal.is_some() && c.refusal.is_none();
        if time(&stored.final_at).is_none() || other_final || contradicts_pair || late_refusal {
            let only_refusal =
                c.refusal.is_some() && stored.refusal.is_none() && stored.contract.is_none();
            if only_refusal {
                return Err(SetOnceConflict("compacted"));
            }
            return merge(stored, &without_compaction(mine));
        }
    }
    let compacted = once("compacted", &stored.compacted, &mine.compacted)?;
    let (quote, commit, contract, refusal) = if let Some(c) = &compacted {
        for (losing, side) in [(false, stored), (stored.compacted.is_some(), mine)] {
            full_side_matches(side, c)?;
            if side.contract.is_some() && c.contract.is_none() {
                return Err(SetOnceConflict("contract"));
            }
            // The stored refusal must be the compaction's, contract or not, as a full merge
            // keeps it. Another device's gives way to the stored one: beside a contract it
            // doesn't count, and otherwise it conflicts only when the compaction keeps none.
            if let Some(r) = side
                .refusal
                .as_ref()
                .filter(|_| !losing || c.contract.is_none())
            {
                let kept = if losing {
                    c.refusal.is_some()
                } else {
                    kept_hash(&r.message).is_some_and(|h| c.refusal.as_ref() == Some(&h))
                };
                if !kept {
                    return Err(SetOnceConflict("refusal"));
                }
            }
        }
        if (stored.user_resolved || mine.user_resolved) && c.contract.is_none() {
            return Err(SetOnceConflict("compacted"));
        }
        (None, None, None, None)
    } else {
        let contract = once("contract", &stored.contract, &mine.contract)?;
        let refusal = match (&stored.refusal, &contract) {
            (Some(kept), _) => Some(kept.clone()),
            (None, None) => mine.refusal.clone(),
            (None, Some(_)) => None,
        };
        (
            once("quote", &stored.quote, &mine.quote)?,
            once("commit", &stored.commit, &mine.commit)?,
            contract,
            refusal,
        )
    };
    let at = |r: &SwapRecord| r.state_at.as_deref().and_then(|s| parse_rfc3339(s).ok());
    // On the same time the write being merged wins, as the receive step keeps the later of
    // two statuses accepted together: `mine` carries a status only when it brings a new one
    // (`merge_change`).
    let (state, detail, state_at) =
        if at(mine) > at(stored) || (at(mine).is_some() && at(mine) == at(stored)) {
            (mine.state, mine.detail, mine.state_at.clone())
        } else {
            (stored.state, stored.detail, stored.state_at.clone())
        };
    let unfunded_alone = |r: &SwapRecord| r.unfunded && !r.timed_out;
    // The post-timeout `unfunded` and `timed_out` pair is written only on a record with no
    // funding txid recorded (swap spec Section 6, Final): merged over one, it is dropped.
    // So is it over a claim that may have been broadcast on a reverse swap, or a preimage the
    // owner knows on a submarine one, and over an uploaded or recovered record, whose missing
    // txid proves nothing. On a reverse swap, a write that saw the same funding txid keeps
    // it: that lockup was invalidated by a conflicting transaction.
    let funding = stored.observed.funding_txid.as_ref();
    let rules_out = match stored.dir {
        Dir::Reverse => {
            funding.is_some_and(|f| mine.observed.funding_txid.as_ref() != Some(f))
                || stored.observed.claim_txid.is_some()
        }
        Dir::Submarine => funding.is_some() || stored.preimage.is_some(),
    } || stored.uploaded
        || stored.recovered == Some(true)
        || doubts(mine, stored);
    let late_pair = !stored.unfunded && mine.unfunded && mine.timed_out && rules_out;
    // A contract the stored record lacked makes the swap not final whatever `final_at` says:
    // it may still need a claim or a refund.
    let holds = |full: &Option<KeptMessage>, c: &Option<Compacted>| {
        full.is_some() || c.as_ref().is_some_and(|c| c.contract.is_some())
    };
    let adds_contract = !holds(&stored.contract, &stored.compacted) && holds(&contract, &compacted);
    let final_at = if compacted.is_some() {
        stored.final_at.clone().or_else(|| mine.final_at.clone())
    } else if adds_contract || contradicts_pair {
        None
    } else {
        stored.final_at.clone()
    };
    Ok(SwapRecord {
        v: stored.v,
        provider: stored.provider.clone(),
        dir: stored.dir,
        quote_id: stored.quote_id.clone(),
        quote,
        quote_checked_at: once(
            "quote_checked_at",
            &stored.quote_checked_at,
            &mine.quote_checked_at,
        )?,
        commit,
        contract,
        recovered: once("recovered", &stored.recovered, &mine.recovered)?,
        swap_id: once("swap_id", &stored.swap_id, &mine.swap_id)?,
        lockup: once("lockup", &stored.lockup, &mine.lockup)?,
        state,
        detail,
        state_at,
        owner_ref: stored.owner_ref.clone(),
        observed: Observed {
            funding_txid: stored
                .observed
                .funding_txid
                .clone()
                .or_else(|| mine.observed.funding_txid.clone()),
            claim_txid: stored
                .observed
                .claim_txid
                .clone()
                .or_else(|| mine.observed.claim_txid.clone()),
        },
        compacted,
        preimage: once("preimage", &stored.preimage, &mine.preimage)?,
        refusal,
        funding_started: stored.funding_started || mine.funding_started,
        unfunded: stored.unfunded || (mine.unfunded && !late_pair),
        // Once true, `timed_out` stays; it joins only a stored record whose `unfunded`, if
        // set, was set with it.
        timed_out: stored.timed_out || (mine.timed_out && !unfunded_alone(stored) && !late_pair),
        failed_back: stored.failed_back || mine.failed_back,
        user_resolved: stored.user_resolved || mine.user_resolved,
        uploaded: stored.uploaded || mine.uploaded,
        paykit: once("paykit", &stored.paykit, &mine.paykit)?,
        // The app sets `final_at` again once it re-reads the merged record and every condition
        // holds; a losing write's `final_at` may rest on a record the merge has changed.
        // A compacted record stays final: late evidence doesn't clear it.
        final_at,
        extra: {
            let mut extra = mine.extra.clone();
            extra.extend(stored.extra.clone());
            extra
        },
    })
}

/// [`merge`] for a write that met a newer `stored` record on `409 conflict`. Only the writer
/// knows whether `mine` brings a new `swap.status` or carries over the one it read, since a
/// new one can repeat the state, detail and time of the version read: `brings_status` says
/// so. A status carried over can't replace one `stored` accepted at the same time.
///
/// # Errors
///
/// [`SetOnceConflict`] naming the member.
pub fn merge_change(
    stored: &SwapRecord,
    mine: &SwapRecord,
    brings_status: bool,
) -> Result<SwapRecord, SetOnceConflict> {
    if brings_status {
        return merge(stored, mine);
    }
    let mut change = mine.clone();
    change.state = None;
    change.detail = None;
    change.state_at = None;
    merge(stored, &change)
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    fn kept(tag: &str) -> KeptMessage {
        KeptMessage {
            app_id: "app".into(),
            sig: tag.into(),
            msg: b64(tag.as_bytes()),
            cert: json!({}),
            accepted_at: None,
        }
    }

    pub(crate) fn real_kept() -> KeptMessage {
        use pubky_dispatch_core::message::Sender;
        let sender = Sender {
            identity: [3; 32],
            app_id: [4; 16],
        };
        let message = Message::new(
            "swap.commit",
            sender,
            [5; 32],
            1_700_000_000_000,
            vec![],
            Map::new(),
        )
        .and_then(|m| m.to_json())
        .expect("message");
        KeptMessage {
            app_id: sender.app_id_text(),
            sig: b64(&[1; 64]),
            msg: b64(&message),
            cert: json!({"body": "e30", "sig": b64(&[2; 64])}),
            accepted_at: Some("2026-12-11T12:00:00.000Z".into()),
        }
    }

    fn base() -> SwapRecord {
        serde_json::from_value(json!({
            "v": 1, "provider": "pk", "dir": "reverse", "quote_id": "q", "quote": "ZnJhbWU",
            "quote_checked_at": "2026-12-11T11:58:00.000Z", "owner_ref": "bitkit-swap-v4:x",
            "commit": {"app_id": "app", "sig": "s", "msg": "bQ", "cert": {}, "accepted_at": null}
        }))
        .expect("fixture parses")
    }

    #[test]
    fn test_record_kept_message_shape() {
        let good = real_kept();
        assert_eq!(good.check(), Ok(()));
        let mut short_sig = good.clone();
        short_sig.sig = "AA".into();
        assert!(short_sig.check().is_err());
        let mut no_cert = good.clone();
        no_cert.cert = json!({});
        assert!(no_cert.check().is_err());
        let mut bad_cert = good.clone();
        bad_cert.cert = json!({"body": "e30", "sig": "not*base64"});
        assert!(bad_cert.check().is_err());
        let mut bad_time = good.clone();
        bad_time.accepted_at = Some("yesterday".into());
        assert!(bad_time.check().is_err());
        let mut other_app = good;
        other_app.app_id = pubky_dispatch_core::message::Sender {
            identity: [3; 32],
            app_id: [7; 16],
        }
        .app_id_text();
        assert!(other_app.check().is_err());
    }

    #[test]
    fn test_record_round_trips_the_spec_shape() {
        let r = base();
        let back: SwapRecord =
            serde_json::from_value(serde_json::to_value(&r).expect("serializes")).expect("parses");
        assert_eq!(back, r);
        assert!(!r.holds_contract());
    }

    #[test]
    fn test_record_merge_keeps_set_once_members() {
        let mut mine = base();
        mine.contract = Some(kept("c"));
        mine.swap_id = Some("s".into());
        let merged = merge(&base(), &mine).expect("merges");
        assert_eq!(merged.contract, Some(kept("c")));
        assert!(merged.holds_contract());
    }

    #[test]
    fn test_record_merge_refuses_a_changed_contract() {
        let mut stored = base();
        stored.contract = Some(kept("c1"));
        let mut mine = base();
        mine.contract = Some(kept("c2"));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("contract")));
    }

    #[test]
    fn test_record_merge_refuses_another_provider() {
        let mut mine = base();
        mine.provider = "other".into();
        assert_eq!(merge(&base(), &mine), Err(SetOnceConflict("provider")));
    }

    #[test]
    fn test_record_merge_never_clears_a_flag() {
        let mut stored = base();
        stored.funding_started = true;
        stored.uploaded = true;
        stored.failed_back = true;
        let merged = merge(&stored, &base()).expect("merges");
        assert!(merged.funding_started && merged.uploaded && merged.failed_back);
    }

    #[test]
    fn test_record_merge_adds_timed_out_with_unfunded() {
        let mut mine = base();
        mine.unfunded = true;
        mine.timed_out = true;
        let merged = merge(&base(), &mine).expect("merges");
        assert!(merged.unfunded && merged.timed_out);
    }

    #[test]
    fn test_record_merge_never_adds_timed_out_to_an_earlier_unfunded() {
        let mut stored = base();
        stored.unfunded = true;
        let mut mine = base();
        mine.unfunded = true;
        mine.timed_out = true;
        let merged = merge(&stored, &mine).expect("merges");
        assert!(merged.unfunded && !merged.timed_out);
    }

    #[test]
    fn test_record_merge_never_clears_timed_out() {
        let mut stored = base();
        stored.unfunded = true;
        stored.timed_out = true;
        let mut mine = base();
        mine.unfunded = true;
        let merged = merge(&stored, &mine).expect("merges");
        assert!(merged.unfunded && merged.timed_out);
    }

    #[test]
    fn test_record_merge_keeps_the_stored_refusal() {
        let mut stored = base();
        stored.refusal = Some(KeptRefusal {
            message: kept("r1"),
            request: None,
        });
        let mut mine = base();
        mine.refusal = Some(KeptRefusal {
            message: kept("r2"),
            request: None,
        });
        assert_eq!(
            merge(&stored, &mine).map(|r| r.refusal.map(|k| k.message.sig)),
            Ok(Some("r1".into()))
        );
    }

    #[test]
    fn test_record_merge_takes_the_later_status() {
        let mut stored = base();
        stored.state = Some(State::InTransit);
        stored.state_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut older = base();
        older.state = Some(State::Pending);
        older.state_at = Some("2026-12-11T11:59:00.000Z".into());
        assert_eq!(
            merge(&stored, &older).map(|r| r.state),
            Ok(Some(State::InTransit))
        );
        let mut newer = base();
        newer.state = Some(State::Delivered);
        newer.state_at = Some("2026-12-11T12:05:00.000Z".into());
        assert_eq!(
            merge(&stored, &newer).map(|r| r.state),
            Ok(Some(State::Delivered))
        );
    }

    #[test]
    fn test_record_merge_keeps_compaction() {
        let mut stored = base();
        stored.quote = None;
        stored.commit = None;
        stored.compacted = Some(compacted(Some(&kept("k"))));
        let merged = merge(&stored, &base()).expect("merges");
        assert!(merged.quote.is_none() && merged.commit.is_none());
        assert!(merged.holds_contract());
    }

    /// A compaction of `base()`, holding `contract`'s hash.
    fn compacted(contract: Option<&KeptMessage>) -> Compacted {
        let b = base();
        Compacted {
            quote: frame_hash(b.quote.as_deref().expect("quote")).expect("hash"),
            commit: kept_hash(b.commit.as_ref().expect("commit")).expect("hash"),
            contract: contract.and_then(kept_hash),
            refusal: None,
            valid_until: 1,
            amount_sat: Sats(1),
            payment_hash: "ph".into(),
            provider_pubkey: None,
            lock: None,
        }
    }

    #[test]
    fn test_record_merge_refuses_compaction_that_drops_a_contract() {
        let mut stored = base();
        stored.contract = Some(kept("c"));
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.compacted = Some(compacted(None));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("contract")));
    }

    #[test]
    fn test_record_merge_never_compacts_a_user_resolved_record_without_contract() {
        let mut stored = base();
        stored.user_resolved = true;
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.compacted = Some(compacted(None));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("compacted")));
    }

    #[test]
    fn test_record_merge_ignores_a_refusal_beside_a_compacted_contract() {
        let mut stored = base();
        stored.quote = None;
        stored.commit = None;
        stored.compacted = Some(compacted(Some(&kept("c"))));
        let mut mine = base();
        mine.refusal = Some(KeptRefusal {
            message: kept("r"),
            request: None,
        });
        assert!(merge(&stored, &mine).is_ok());
    }

    #[test]
    fn test_record_merge_takes_a_compaction_of_the_same_messages() {
        let mut stored = base();
        stored.contract = Some(kept("c"));
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.quote = None;
        mine.commit = None;
        mine.compacted = Some(compacted(Some(&kept("c"))));
        assert!(merge(&stored, &mine).expect("merges").compacted.is_some());
        assert!(merge(&mine, &stored).expect("merges").compacted.is_some());
    }

    #[test]
    fn test_record_merge_refuses_a_compaction_of_other_messages() {
        let mut stored = base();
        stored.contract = Some(kept("c"));
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.compacted = Some(compacted(Some(&kept("other"))));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("contract")));
        assert_eq!(merge(&mine, &stored), Err(SetOnceConflict("contract")));
        let mut other_quote = compacted(Some(&kept("c")));
        other_quote.quote = "AAAA".into();
        mine.compacted = Some(other_quote);
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("quote")));
    }

    #[test]
    fn test_record_merge_refuses_an_undecodable_message_beside_a_compaction() {
        let mut stored = base();
        let mut broken = kept("c");
        broken.msg = "not*base64".into();
        stored.contract = Some(broken);
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.compacted = Some(compacted(None));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("contract")));
    }

    #[test]
    fn test_record_merge_keeps_a_stored_compacted_refusal_over_another() {
        let refusal = |tag| KeptRefusal {
            message: kept(tag),
            request: None,
        };
        let mut stored = base();
        stored.quote = None;
        stored.commit = None;
        let mut c = compacted(None);
        c.refusal = kept_hash(&kept("r1"));
        stored.compacted = Some(c);
        let mut mine = base();
        mine.refusal = Some(refusal("r2"));
        assert!(merge(&stored, &mine).is_ok());
        // A stored full refusal the incoming compaction doesn't hold would be lost.
        let mut full = base();
        full.refusal = Some(refusal("r2"));
        // A final swap: a compaction onto one that isn't is dropped unchecked.
        full.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut incoming = base();
        let mut c = compacted(None);
        c.refusal = kept_hash(&kept("r1"));
        incoming.compacted = Some(c);
        assert_eq!(merge(&full, &incoming), Err(SetOnceConflict("refusal")));
        // Beside a stored compaction that keeps no refusal, another device's would be lost.
        stored.compacted = Some(compacted(None));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("refusal")));
    }

    #[test]
    fn test_record_merge_keeps_only_the_stored_final_at() {
        let mut stored = base();
        stored.contract = Some(kept("c"));
        stored.funding_started = true;
        let mut mine = base();
        mine.refusal = Some(KeptRefusal {
            message: kept("r"),
            request: None,
        });
        mine.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let merged = merge(&stored, &mine).expect("merges");
        assert_eq!((merged.refusal, merged.final_at), (None, None));
        stored.final_at = Some("2026-12-10T12:00:00.000Z".into());
        assert_eq!(
            merge(&stored, &base()).map(|r| r.final_at),
            Ok(stored.final_at.clone())
        );
    }

    #[test]
    fn test_record_merge_drops_the_timeout_pair_over_a_funding_txid() {
        let mut stored = base();
        stored.observed.funding_txid = Some("tx".into());
        let mut mine = base();
        mine.unfunded = true;
        mine.timed_out = true;
        let merged = merge(&stored, &mine).expect("merges");
        assert!(!merged.unfunded && !merged.timed_out);
        let merged = merge(&base(), &mine).expect("merges");
        assert!(merged.unfunded && merged.timed_out);
    }

    #[test]
    fn test_record_merge_drops_final_at_when_it_adds_a_contract() {
        let mut stored = base();
        stored.user_resolved = true;
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.contract = Some(kept("c"));
        let merged = merge(&stored, &mine).expect("merges");
        assert!(merged.holds_contract());
        assert_eq!(merged.final_at, None);
    }

    #[test]
    fn test_record_merge_drops_the_timeout_pair_over_claim_or_preimage() {
        let mut mine = base();
        mine.unfunded = true;
        mine.timed_out = true;
        let mut claimed = base();
        claimed.observed.claim_txid = Some("claim".into());
        assert!(!merge(&claimed, &mine).expect("merges").timed_out);
        let mut submarine = base();
        submarine.dir = Dir::Submarine;
        submarine.preimage = Some("p".into());
        let mut late = mine.clone();
        late.dir = Dir::Submarine;
        assert!(!merge(&submarine, &late).expect("merges").timed_out);
        // On a submarine swap a funding txid rules it out, even one the write saw too.
        let mut funded = base();
        funded.dir = Dir::Submarine;
        funded.observed.funding_txid = Some("tx".into());
        let mut seen = late.clone();
        seen.observed.funding_txid = Some("tx".into());
        assert!(!merge(&funded, &seen).expect("merges").timed_out);
        // On a reverse swap, a write that saw the same funding txid keeps the pair.
        let mut funded = base();
        funded.observed.funding_txid = Some("tx".into());
        mine.observed.funding_txid = Some("tx".into());
        let merged = merge(&funded, &mine).expect("merges");
        assert!(merged.unfunded && merged.timed_out);
    }

    #[test]
    fn test_record_merge_drops_final_at_over_evidence_against_a_stored_timeout() {
        let mut stored = base();
        stored.unfunded = true;
        stored.timed_out = true;
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.observed.claim_txid = Some("claim".into());
        let merged = merge(&stored, &mine).expect("merges");
        assert!(merged.unfunded && merged.timed_out, "the flags stay");
        assert_eq!(merged.final_at, None);
        assert_eq!(
            merge(&stored, &base()).map(|r| r.final_at),
            Ok(stored.final_at.clone())
        );
        // A funding txid the stored record lacks, or another one, on either direction.
        for dir in [Dir::Reverse, Dir::Submarine] {
            let (mut s, mut m) = (stored.clone(), base());
            s.dir = dir;
            m.dir = dir;
            m.observed.funding_txid = Some("tx".into());
            assert_eq!(merge(&s, &m).map(|r| r.final_at), Ok(None));
            s.observed.funding_txid = Some("other".into());
            assert_eq!(merge(&s, &m).map(|r| r.final_at), Ok(None));
            // The same txid is the one the pair was written beside: no new evidence.
            s.observed.funding_txid = Some("tx".into());
            assert_eq!(merge(&s, &m).map(|r| r.final_at), Ok(s.final_at.clone()));
        }
        let (mut s, mut m) = (stored.clone(), base());
        s.dir = Dir::Submarine;
        m.dir = Dir::Submarine;
        m.preimage = Some("p".into());
        assert_eq!(merge(&s, &m).map(|r| r.final_at), Ok(None)); // A claim txid other than the stored one, and the same one.
        let (mut s, mut m) = (stored.clone(), base());
        s.observed.claim_txid = Some("c1".into());
        m.observed.claim_txid = Some("c2".into());
        assert_eq!(merge(&s, &m).map(|r| r.final_at), Ok(None));
        m.observed.claim_txid = Some("c1".into());
        assert_eq!(merge(&s, &m).map(|r| r.final_at), Ok(s.final_at.clone()));
    }

    /// A submarine swap finalized by the post-timeout pair.
    fn final_by_timeout() -> SwapRecord {
        let mut r = base();
        r.dir = Dir::Submarine;
        r.unfunded = true;
        r.timed_out = true;
        r.final_at = Some("2026-12-11T12:00:00.000Z".into());
        r
    }

    #[test]
    fn test_record_merge_keeps_a_compacted_record_final() {
        let mut stored = final_by_timeout();
        stored.quote = None;
        stored.commit = None;
        stored.compacted = Some(compacted(None));
        let mut late = base();
        late.dir = Dir::Submarine;
        late.observed.funding_txid = Some("tx".into());
        assert_eq!(
            merge(&stored, &late).map(|r| r.final_at),
            Ok(stored.final_at.clone())
        );
    }

    #[test]
    fn test_record_merge_drops_a_stale_compaction() {
        let mut compaction = final_by_timeout();
        compaction.quote = None;
        compaction.commit = None;
        compaction.compacted = Some(compacted(None));
        let kept_messages =
            |r: &SwapRecord| r.compacted.is_none() && r.quote.is_some() && r.commit.is_some();
        // The stored record lost `final_at` to a late lockup: the compaction is dropped and
        // the swap goes on with its messages.
        let mut stored = final_by_timeout();
        stored.final_at = None;
        stored.observed.funding_txid = Some("late".into());
        let merged = merge(&stored, &compaction).expect("merges");
        assert!(kept_messages(&merged) && merged.final_at.is_none());
        assert_eq!(merged.observed.funding_txid.as_deref(), Some("late"));
        // Or the compaction's own write brings evidence that clears it.
        let mut late = compaction.clone();
        late.observed.funding_txid = Some("tx".into());
        let merged = merge(&final_by_timeout(), &late).expect("merges");
        assert!(kept_messages(&merged) && merged.final_at.is_none());
        assert!(merge(&final_by_timeout(), &compaction)
            .expect("merges")
            .compacted
            .is_some());
        // Or it marks the record uploaded, so its missing txid proves nothing.
        let mut uploaded = compaction.clone();
        uploaded.uploaded = true;
        let merged = merge(&final_by_timeout(), &uploaded).expect("merges");
        assert!(kept_messages(&merged) && merged.final_at.is_none());
        // Or it was prepared on another `final_at` than the stored one: the swap became
        // final again since, and its retention runs from the stored date.
        let mut again = final_by_timeout();
        again.final_at = Some("2027-01-20T00:00:00Z".into());
        let merged = merge(&again, &compaction).expect("merges");
        assert!(kept_messages(&merged));
        assert_eq!(merged.final_at, again.final_at);
        // Or a late contract reached the stored record after the compaction was prepared:
        // its hashes are never checked against a message it never saw.
        let mut late_contract = final_by_timeout();
        late_contract.final_at = None;
        late_contract.contract = Some(kept("c"));
        let merged = merge(&late_contract, &compaction).expect("merges");
        assert!(kept_messages(&merged) && merged.contract.is_some());
        // The same instant written another way is the same `final_at`.
        let mut same_instant = final_by_timeout();
        same_instant.final_at = Some("2026-12-11T12:00:00Z".into());
        assert!(merge(&same_instant, &compaction)
            .expect("merges")
            .compacted
            .is_some());
        // Made stale by this merge's evidence while the stored record gained a refusal its
        // hashes never saw: dropped, not a conflict on the refusal.
        let mut refused = final_by_timeout();
        refused.refusal = Some(KeptRefusal {
            message: kept("r"),
            request: None,
        });
        let mut evidence = compaction.clone();
        evidence.preimage = Some("p".into());
        let merged = merge(&refused, &evidence).expect("merges");
        assert!(kept_messages(&merged) && merged.refusal.is_some());
        assert!(merged.final_at.is_none());
        // A stored `final_at` that doesn't read isn't final.
        let mut unread = final_by_timeout();
        unread.final_at = Some("soon".into());
        assert!(kept_messages(&merge(&unread, &compaction).expect("merges")));
        // An unreadable `final_at` matches nothing.
        let mut unreadable = compaction.clone();
        unreadable.final_at = Some("soon".into());
        assert!(kept_messages(
            &merge(&final_by_timeout(), &unreadable).expect("merges")
        ));
        // One that adds a contract the stored record lacked can't be dropped without losing
        // the contract, whether the stored record isn't final or this merge makes it so.
        let mut with_contract = compaction.clone();
        with_contract.compacted = Some(compacted(Some(&kept("c"))));
        let mut not_final = final_by_timeout();
        not_final.final_at = None;
        assert_eq!(
            merge(&not_final, &with_contract),
            Err(SetOnceConflict("compacted"))
        );
        assert_eq!(
            merge(&final_by_timeout(), &with_contract),
            Err(SetOnceConflict("compacted"))
        );
        // A compacted side's `final_at` survives whichever side holds it.
        let mut bare = compaction.clone();
        bare.final_at = None;
        assert_eq!(
            merge(&bare, &compaction).map(|r| r.final_at),
            Ok(compaction.final_at.clone())
        );
    }

    #[test]
    fn test_record_merge_drops_the_timeout_pair_over_an_uploaded_or_recovered_record() {
        let mut pair = base();
        pair.unfunded = true;
        pair.timed_out = true;
        let mut uploaded = base();
        uploaded.uploaded = true;
        let merged = merge(&uploaded, &pair).expect("merges");
        assert!(!merged.unfunded && !merged.timed_out);
        let mut recovered = base();
        recovered.contract = Some(kept("c"));
        recovered.recovered = Some(true);
        let merged = merge(&recovered, &pair).expect("merges");
        assert!(!merged.unfunded && !merged.timed_out);
        // The flag can arrive with the write that brings the pair: the first write over an
        // upload sets it.
        let mut uploaded_pair = pair.clone();
        uploaded_pair.uploaded = true;
        let merged = merge(&base(), &uploaded_pair).expect("merges");
        assert!(merged.uploaded && !merged.unfunded && !merged.timed_out);
        let mut recovered_pair = pair.clone();
        recovered_pair.contract = Some(kept("c"));
        recovered_pair.recovered = Some(true);
        let merged = merge(&base(), &recovered_pair).expect("merges");
        assert!(!merged.unfunded && !merged.timed_out);
        assert!(merge(&base(), &pair).expect("merges").timed_out);
    }

    #[test]
    fn test_record_merge_drops_final_at_when_a_write_doubts_a_stored_timeout() {
        let stored = final_by_timeout();
        let mut uploaded = base();
        uploaded.dir = Dir::Submarine;
        uploaded.uploaded = true;
        assert_eq!(merge(&stored, &uploaded).map(|r| r.final_at), Ok(None));
        let mut recovered = uploaded.clone();
        recovered.uploaded = false;
        recovered.recovered = Some(true);
        assert_eq!(merge(&stored, &recovered).map(|r| r.final_at), Ok(None));
        // A record that already held it was final with it.
        let mut held = stored.clone();
        held.uploaded = true;
        assert_eq!(
            merge(&held, &uploaded).map(|r| r.final_at),
            Ok(held.final_at.clone())
        );
        let mut held = stored.clone();
        held.recovered = Some(true);
        assert_eq!(
            merge(&held, &recovered).map(|r| r.final_at),
            Ok(held.final_at.clone())
        );
        // A change to `recovered` is that member's conflict, never a doubt.
        held.recovered = Some(false);
        assert_eq!(merge(&held, &recovered), Err(SetOnceConflict("recovered")));
    }

    #[test]
    fn test_record_merge_refuses_a_compaction_of_another_commit() {
        let mut stored = base();
        stored.commit = Some(kept("other"));
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.quote = None;
        mine.commit = None;
        mine.compacted = Some(compacted(None));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("commit")));
    }

    #[test]
    fn test_record_merge_drops_a_compaction_older_than_a_stored_refusal() {
        let mut stored = base();
        stored.contract = Some(kept("c"));
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        stored.refusal = Some(KeptRefusal {
            message: kept("r1"),
            request: None,
        });
        let mut mine = base();
        mine.compacted = Some(compacted(Some(&kept("c"))));
        // Prepared before the refusal arrived: dropped, and the stored messages stay.
        let merged = merge(&stored, &mine).expect("merges");
        assert!(merged.compacted.is_none());
        assert_eq!(merged.refusal, stored.refusal);
        assert_eq!(merged.contract, stored.contract);
        assert_eq!(merged.final_at, stored.final_at);
    }

    #[test]
    fn test_record_merge_refuses_a_stale_compaction_of_other_messages() {
        let mut stored = base();
        stored.contract = Some(kept("c1"));
        let mut mine = base();
        mine.quote = None;
        mine.commit = None;
        mine.compacted = Some(compacted(Some(&kept("c2"))));
        mine.final_at = Some("2026-12-11T12:00:00.000Z".into());
        mine.observed.funding_txid = Some("tx".into());
        // Not final, or final at another time: the contracts still differ.
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("contract")));
        stored.final_at = Some("2027-01-20T12:00:00.000Z".into());
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("contract")));
        stored.contract = Some(kept("c2"));
        stored.commit = Some(kept("other"));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("commit")));
    }

    #[test]
    fn test_record_merge_refuses_a_stale_compaction_of_the_only_refusal() {
        let mut mine = base();
        mine.quote = None;
        mine.commit = None;
        let mut c = compacted(None);
        c.refusal = kept_hash(&kept("r1"));
        mine.compacted = Some(c);
        assert_eq!(merge(&base(), &mine), Err(SetOnceConflict("compacted")));
        // The stored record holds a refusal of its own: nothing is lost.
        let mut stored = base();
        stored.refusal = Some(KeptRefusal {
            message: kept("r2"),
            request: None,
        });
        let merged = merge(&stored, &mine).expect("merges");
        assert_eq!(merged.refusal, stored.refusal);
        assert!(merged.compacted.is_none());
    }

    #[test]
    fn test_record_merge_refuses_a_compaction_of_another_refusal_beside_a_contract() {
        let mut stored = base();
        stored.contract = Some(kept("c"));
        stored.final_at = Some("2026-12-11T12:00:00.000Z".into());
        stored.refusal = Some(KeptRefusal {
            message: kept("r1"),
            request: None,
        });
        let mut mine = base();
        let mut c = compacted(Some(&kept("c")));
        c.refusal = kept_hash(&kept("r2"));
        mine.compacted = Some(c);
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("refusal")));
    }

    #[test]
    fn test_record_keeps_members_it_does_not_know() {
        let mut v = serde_json::to_value(base()).expect("serializes");
        v["later"] = json!({"x": true});
        let read: SwapRecord = serde_json::from_value(v).expect("parses");
        let merged = merge(&read, &base()).expect("merges");
        assert_eq!(
            serde_json::to_value(&merged).expect("serializes")["later"],
            json!({"x": true})
        );
        let merged = merge(&base(), &read).expect("merges");
        assert_eq!(
            serde_json::to_value(&merged).expect("serializes")["later"],
            json!({"x": true})
        );
    }

    #[test]
    fn test_record_reads_null_flags_as_missing() {
        let mut v = serde_json::to_value(base()).expect("serializes");
        v["funding_started"] = Value::Null;
        v["observed"] = Value::Null;
        let read: SwapRecord = serde_json::from_value(v).expect("parses");
        assert!(!read.funding_started);
        assert_eq!(read.observed, Observed::default());
    }

    #[test]
    fn test_record_merge_drops_a_refusal_after_the_contract() {
        let mut stored = base();
        stored.contract = Some(kept("c"));
        let mut mine = base();
        mine.refusal = Some(KeptRefusal {
            message: kept("r"),
            request: None,
        });
        assert_eq!(merge(&stored, &mine).map(|r| r.refusal), Ok(None));
    }

    #[test]
    fn test_record_merge_takes_the_written_status_on_the_same_time() {
        let mut stored = base();
        stored.state = Some(State::InTransit);
        stored.state_at = Some("2026-12-11T12:00:00.000Z".into());
        let mut mine = base();
        mine.state = Some(State::Delivered);
        mine.state_at = Some("2026-12-11T12:00:00Z".into());
        assert_eq!(
            merge(&stored, &mine).map(|r| r.state),
            Ok(Some(State::Delivered))
        );
        // A write with no status of its own keeps the stored one.
        assert_eq!(
            merge(&stored, &base()).map(|r| r.state),
            Ok(Some(State::InTransit))
        );
    }

    #[test]
    fn test_record_merge_change_keeps_a_newer_status_over_a_carried_one() {
        let at = Some("2026-12-11T12:00:00.000Z".to_string());
        let mut read = base();
        read.state = Some(State::InTransit);
        read.state_at.clone_from(&at);
        let mut stored = read.clone();
        stored.state = Some(State::Delivered);
        // A funding write built on `read` carries its status over unchanged.
        let mut funding = read.clone();
        funding.observed.funding_txid = Some("ab".repeat(32));
        let merged = merge_change(&stored, &funding, false).unwrap();
        assert_eq!(merged.state, Some(State::Delivered));
        assert!(merged.observed.funding_txid.is_some());
        // A write that brings a new status at the same time still wins.
        let mut status = read.clone();
        status.state = Some(State::Failed);
        let merged = merge_change(&stored, &status, true).unwrap();
        assert_eq!(merged.state, Some(State::Failed));
        // Also one that repeats the state, detail and time of the version read.
        let merged = merge_change(&stored, &read, true).unwrap();
        assert_eq!(merged.state, Some(State::InTransit));
    }

    #[test]
    fn test_record_merge_orders_status_by_time_not_text() {
        let mut stored = base();
        stored.state = Some(State::Delivered);
        stored.state_at = Some("2026-12-11T12:00:00.500Z".into());
        let mut mine = base();
        mine.state = Some(State::Pending);
        mine.state_at = Some("2026-12-11T12:00:00Z".into());
        assert_eq!(
            merge(&stored, &mine).map(|r| r.state),
            Ok(Some(State::Delivered))
        );
    }

    #[test]
    fn test_record_uploaded_record_may_always_have_been_funded() {
        let mut r = base();
        r.uploaded = true;
        assert!(r.funding_may_have_started(false));
        let mut rebuilt = base();
        rebuilt.recovered = Some(true);
        assert!(rebuilt.funding_may_have_started(false));
        assert!(
            base().funding_may_have_started(true),
            "an upload not yet written over"
        );
    }

    #[test]
    fn test_record_funding_evidence_follows_the_direction() {
        let mut r = base();
        assert!(!r.funding_may_have_started(false));
        r.funding_started = true;
        assert!(r.funding_may_have_started(false));
        r.dir = Dir::Submarine;
        assert!(!r.funding_may_have_started(false));
        r.observed.funding_txid = Some("tx".into());
        assert!(r.funding_may_have_started(false));
    }
}

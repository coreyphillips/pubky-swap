//! A swap's record in `swap.swaps` and the merge of two of its versions (swap spec Section 6).
//!
//! Every write is compare-and-swap on the version read. On `409 conflict` the app merges its
//! change into the stored record with [`merge`] and writes again. The members that decide
//! whether anything was or can be funded are set once or, once `true`, never change.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use pubky_dispatch_core::enc::{unb64, unb64_array};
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
    /// 64-byte signature and message bytes in base64url, and a certificate in the Dispatch's
    /// carrying form. Verifying it is the reader's, historically.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check(&self) -> Result<(), String> {
        let shaped = !self.app_id.is_empty()
            && unb64_array::<64>(&self.sig).is_ok()
            && unb64(&self.msg).is_ok_and(|m| !m.is_empty())
            && serde_json::from_value::<SignedDoc>(self.cert.clone()).is_ok();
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
/// Final, then compacted): their hashes, and what a late lockup still needs.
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
    #[serde(default)]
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
    #[serde(default)]
    pub funding_started: bool,
    /// The funder stopped before funding, or past the timeout nothing can fund it any more.
    #[serde(default)]
    pub unfunded: bool,
    /// Set with `unfunded` past the timeout: nothing can pay the payee any more.
    #[serde(default)]
    pub timed_out: bool,
    /// A reverse swap's Lightning payment failed back.
    #[serde(default)]
    pub failed_back: bool,
    /// The user confirmed a swap uploaded after a provider loss never ran.
    #[serde(default)]
    pub user_resolved: bool,
    /// The record was filled from an upload after a provider loss.
    #[serde(default)]
    pub uploaded: bool,
    /// The Paykit attempt the swap pays.
    #[serde(default)]
    pub paykit: Option<PaykitLink>,
    /// When the swap became final.
    #[serde(default)]
    pub final_at: Option<String>,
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
/// - a full side merged with a compacted one must not hold a contract or refusal the
///   compaction says was never recorded, and a record without a contract that holds
///   `user_resolved` is never compacted;
/// - `refusal`, once set, keeps the stored one, and counts only while no contract is
///   recorded, so one arriving after the contract is not added; `final_at` keeps the stored
///   one;
/// - `funding_started`, `uploaded`, `unfunded`, `failed_back` and `user_resolved`, once
///   `true`, stay `true`; `timed_out` too, but never joins an `unfunded` set without it;
/// - `state` and `detail` come from the later `state_at`;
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
    let compacted = once("compacted", &stored.compacted, &mine.compacted)?;
    let (quote, commit, contract, refusal) = if let Some(c) = &compacted {
        for side in [stored, mine] {
            if side.contract.is_some() && c.contract.is_none() {
                return Err(SetOnceConflict("contract"));
            }
            // A refusal counts only while no contract is recorded.
            if side.refusal.is_some() && c.refusal.is_none() && c.contract.is_none() {
                return Err(SetOnceConflict("refusal"));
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
    let (state, detail, state_at) = if at(mine) > at(stored) {
        (mine.state, mine.detail, mine.state_at.clone())
    } else {
        (stored.state, stored.detail, stored.state_at.clone())
    };
    let unfunded_alone = |r: &SwapRecord| r.unfunded && !r.timed_out;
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
        unfunded: stored.unfunded || mine.unfunded,
        // Once true, `timed_out` stays; it joins only a stored record whose `unfunded`, if
        // set, was set with it.
        timed_out: stored.timed_out || (mine.timed_out && !unfunded_alone(stored)),
        failed_back: stored.failed_back || mine.failed_back,
        user_resolved: stored.user_resolved || mine.user_resolved,
        uploaded: stored.uploaded || mine.uploaded,
        paykit: once("paykit", &stored.paykit, &mine.paykit)?,
        final_at: stored.final_at.clone().or_else(|| mine.final_at.clone()),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn kept(tag: &str) -> KeptMessage {
        KeptMessage {
            app_id: "app".into(),
            sig: tag.into(),
            msg: tag.into(),
            cert: json!({}),
            accepted_at: None,
        }
    }

    fn base() -> SwapRecord {
        serde_json::from_value(json!({
            "v": 1, "provider": "pk", "dir": "reverse", "quote_id": "q", "quote": "frame",
            "quote_checked_at": "2026-12-11T11:58:00.000Z", "owner_ref": "bitkit-swap-v4:x",
            "commit": {"app_id": "app", "sig": "s", "msg": "m", "cert": {}, "accepted_at": null}
        }))
        .expect("fixture parses")
    }

    #[test]
    fn test_record_kept_message_shape() {
        let good = KeptMessage {
            app_id: "app".into(),
            sig: pubky_dispatch_core::enc::b64(&[1; 64]),
            msg: pubky_dispatch_core::enc::b64(b"{}"),
            cert: json!({"body": "e30", "sig": "AA"}),
            accepted_at: None,
        };
        assert_eq!(good.check(), Ok(()));
        let mut short_sig = good.clone();
        short_sig.sig = "AA".into();
        assert!(short_sig.check().is_err());
        let mut no_cert = good;
        no_cert.cert = json!({});
        assert!(no_cert.check().is_err());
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
        stored.compacted = Some(Compacted {
            quote: "hq".into(),
            commit: "hc".into(),
            contract: Some("hk".into()),
            refusal: None,
            valid_until: 1,
            amount_sat: Sats(1),
            payment_hash: "ph".into(),
            provider_pubkey: None,
            lock: None,
        });
        let merged = merge(&stored, &base()).expect("merges");
        assert!(merged.quote.is_none() && merged.commit.is_none());
        assert!(merged.holds_contract());
    }

    fn compacted(contract: Option<&str>) -> Compacted {
        Compacted {
            quote: "hq".into(),
            commit: "hc".into(),
            contract: contract.map(str::to_owned),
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
        let mut mine = base();
        mine.compacted = Some(compacted(None));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("contract")));
    }

    #[test]
    fn test_record_merge_never_compacts_a_user_resolved_record_without_contract() {
        let mut stored = base();
        stored.user_resolved = true;
        let mut mine = base();
        mine.compacted = Some(compacted(None));
        assert_eq!(merge(&stored, &mine), Err(SetOnceConflict("compacted")));
    }

    #[test]
    fn test_record_merge_ignores_a_refusal_beside_a_compacted_contract() {
        let mut stored = base();
        stored.quote = None;
        stored.commit = None;
        stored.compacted = Some(compacted(Some("hk")));
        let mut mine = base();
        mine.refusal = Some(KeptRefusal {
            message: kept("r"),
            request: None,
        });
        assert!(merge(&stored, &mine).is_ok());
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

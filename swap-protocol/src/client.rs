//! The protocol as a Dispatch client runs it: the checks every received message passes, the
//! kinds an app accepts, the `swap.swaps` collection, and the receive step.
//!
//! The receive step keeps each verified message an owner sends (a commit or a request), as
//! swap spec Section 6 keeps messages, in the protocol's local store under [`INBOX_PREFIX`],
//! keyed by its position in the inbox, and moves the cursor in the same batch. Within one
//! generation a scan returns messages in feed order; across generations a reader orders them
//! with the Dispatch client's `App::received_order` on the `generation` and `seq` each entry
//! keeps (Dispatch spec 8.3).
//!
//! A provider's answer is kept only when it answers a commit or request the owner holds
//! (swap spec Section 6, "What the owner keeps from its inbox"): the owner registers each
//! one it sends with [`hold`] before the commit or request can be answered, and the receive
//! step holds the commit of every `swap.swaps` record it observes that isn't final, in the
//! read that brings the record, so another own app's swap is held before the answers later
//! in that read are judged. An answer the feed shows before any record this app can read,
//! such as one before a record rewritten since, finds nothing held and is consumed: for a
//! swap it first learns of from a record, the owner asks again with `swap.status_request`
//! (swap spec Section 9.1). The answer goes into one slot per role under
//! [`ANSWER_PREFIX`]. The owner logic writes a slot into the swap's record, then empties it
//! with [`take`], and [`release`] forgets a commit or request with its slots. An answer to
//! nothing held is consumed with no processed pair (Dispatch spec 11), so what a provider
//! sends grows nothing beyond one slot per role per held commit or request.
//!
//! Acting on it (an owner recording a contract under its fence and
//! funding, a provider building a contract) belongs to the owner and provider logic that
//! reads those entries; this crate gives them the rules, in [`crate::kinds`] and
//! [`crate::record`].

use pubky_dispatch_client::app::{
    decode_local_state, Collection, Effect, FeedPosition, LocalWrite, MissedEntries, Outcome,
    Protocol, ProtocolLayer, ReceiveContext, ReceivedMessage, RecordContent, RecordExpiry,
    RecordObservation, ResendNeeded, RestoreContext, StoreFailure,
};
use pubky_dispatch_client::StoreError;
use pubky_dispatch_core::enc::{b64, pubky_key, unb64};
use pubky_dispatch_core::message::{Message, Sender};
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::time::rfc3339;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::collection;
use crate::kinds::{self, Chained, Commit, Contract, Dir, Kind, Refusal, Status};
use crate::record::KeptMessage;
use crate::scopes::{is_own_root, permissions_for, SwapScope, PROTOCOL};

/// The local key prefix of received messages: `inbox/<generation>/<seq>`, each 20 digits, the
/// entry's position in the inbox. A retry of the same entry reports the same position, so it
/// writes the same key. Keys sort in feed order within a generation only: a move or a key
/// change continues the sequence under the next generation, so a reader orders entries of
/// different generations with `App::received_order` (Dispatch spec 8.3).
pub const INBOX_PREFIX: &[u8] = b"inbox/";

/// The local key prefix of the commits and requests the owner holds: `held/<hash>`, the
/// message hash in lowercase hex, holding a [`Held`].
pub const HELD_PREFIX: &[u8] = b"held/";

/// The local key prefix of kept answers: `answer/<hash>/<role>`, `<hash>` naming what they
/// answer as under [`HELD_PREFIX`], each holding a [`Received`], or nothing once [`take`]n.
pub const ANSWER_PREFIX: &[u8] = b"answer/";

/// The local key a restore writes, in the commit that installs the backup: while it is held,
/// every queued `swap.commit` came from the backup, whether the restore held it or not, and is
/// withdrawn before anything is sent (swap spec Section 9.3). A restore stopped before that
/// leaves it, so the next load finishes the work. The app deletes it with [`end_restore`] once
/// the withdrawals have committed. Reconcile mode doesn't say so much: a feed gap or a
/// provider loss turns it on with no restore, and those keep their commits.
pub const RESTORED_KEY: &[u8] = b"restored";

/// What the owner holds: a commit or request whose answers it keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldKind {
    /// A `swap.commit`.
    Commit,
    /// A `swap.status_request`.
    StatusRequest,
    /// A `swap.list_request`.
    ListRequest,
}

/// A commit or request the owner holds (swap spec Section 6, "What the owner keeps from its
/// inbox").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    /// What it is.
    pub kind: HeldKind,
    /// The provider it went to, base64url: only that identity's answers are kept.
    pub provider: String,
    /// A submarine commit's `payment_hash`: a status preimage that hashes to it is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_hash: Option<String>,
    /// Another own app wrote the commit: its contract is that app's to record (swap spec
    /// Section 6, "Verified on use"), so this app keeps none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other_app: bool,
}

impl Held {
    /// A commit sent to `provider`, its `payment_hash` kept when its keys show a submarine
    /// swap.
    pub fn commit(commit: &Commit, provider: &[u8; 32]) -> Self {
        Self {
            kind: HeldKind::Commit,
            provider: b64(provider),
            payment_hash: (commit.dir() == Some(Dir::Submarine))
                .then(|| commit.payment_hash.clone()),
            other_app: false,
        }
    }

    /// A `swap.status_request` sent to `provider`.
    pub fn status_request(provider: &[u8; 32]) -> Self {
        Self {
            kind: HeldKind::StatusRequest,
            provider: b64(provider),
            payment_hash: None,
            other_app: false,
        }
    }

    /// A `swap.list_request` sent to `provider`.
    pub fn list_request(provider: &[u8; 32]) -> Self {
        Self {
            kind: HeldKind::ListRequest,
            provider: b64(provider),
            payment_hash: None,
            other_app: false,
        }
    }
}

/// The slot a kept answer fills: at most one of each per held commit or request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A commit's first contract: a `swap.contract`, or a `swap.status` carrying one that
    /// answers the commit. Kept only where this app may record it ([`Held::other_app`]).
    Contract,
    /// A commit's `swap.status` with the latest acceptance time.
    Status,
    /// A submarine commit's first `swap.status` carrying a preimage of its `payment_hash`.
    Preimage,
    /// A commit's `swap.refusal`: the first one that shows the commit made no swap
    /// ([`kinds::RefusalCode::made_no_swap`]), which stays for the record's `refusal`, and
    /// until one comes, the latest other one.
    Refusal,
    /// A request's first answer, which closes it.
    Answer,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Contract => "contract",
            Role::Status => "status",
            Role::Preimage => "preimage",
            Role::Refusal => "refusal",
            Role::Answer => "answer",
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The local key of what the owner holds under the message hash `hash`.
pub fn held_key(hash: &[u8; 32]) -> Vec<u8> {
    [HELD_PREFIX, hex(hash).as_bytes()].concat()
}

/// The local key prefix of the answers kept for `hash`.
pub fn answer_prefix(hash: &[u8; 32]) -> Vec<u8> {
    [ANSWER_PREFIX, hex(hash).as_bytes(), b"/"].concat()
}

/// The local key of the answer kept for `hash` in `role`.
pub fn answer_key(hash: &[u8; 32], role: Role) -> Vec<u8> {
    [answer_prefix(hash).as_slice(), role.as_str().as_bytes()].concat()
}

/// The write that holds the commit or request whose message hash is `hash`, committed with
/// `App::protocol_commit` before the message is queued, so no answer can come first.
///
/// # Errors
///
/// When `held` can't be serialized.
pub fn hold(hash: &[u8; 32], held: &Held) -> Result<LocalWrite, serde_json::Error> {
    Ok(LocalWrite::Put {
        key: held_key(hash),
        value: serde_json::to_vec(held)?,
    })
}

/// The write that empties the slot `role` of `hash`, once the owner has written its answer
/// into the swap's record or no longer needs it. The slot keeps an empty value, so a slot
/// filled once stays filled and a later answer for it still changes nothing until
/// [`release`]. It is for those slots: a later answer replaces the [`Role::Status`] and
/// [`Role::Refusal`] slots in place, so taking one could drop a newer answer than the one
/// written; those are emptied by [`release`].
pub fn take(hash: &[u8; 32], role: Role) -> LocalWrite {
    LocalWrite::Put {
        key: answer_key(hash, role),
        value: Vec::new(),
    }
}

/// The writes that forget the commit or request `hash` and every answer kept for it: later
/// answers to it are consumed with no effect.
pub fn release(hash: &[u8; 32]) -> [LocalWrite; 2] {
    [
        LocalWrite::Delete {
            key: held_key(hash),
        },
        LocalWrite::DeletePrefix {
            prefix: answer_prefix(hash),
        },
    ]
}

/// The write that ends a restore's work on the queued commits: it deletes [`RESTORED_KEY`].
pub fn end_restore() -> LocalWrite {
    LocalWrite::Delete {
        key: RESTORED_KEY.to_vec(),
    }
}

/// Whether `kept` is a refusal that shows its commit made no swap.
fn made_no_swap(kept: &KeptMessage) -> bool {
    #[derive(Deserialize)]
    struct Body {
        body: Refusal,
    }
    unb64(&kept.msg)
        .ok()
        .and_then(|json| serde_json::from_slice::<Body>(&json).ok())
        .is_some_and(|message| message.body.code.made_no_swap())
}

fn position(received: &Received) -> FeedPosition {
    FeedPosition {
        generation: received.generation,
        seq: received.seq,
    }
}

/// Whether `preimage`, lowercase hex, hashes to `payment_hash` with SHA-256.
fn preimage_matches(preimage: &str, payment_hash: &str) -> bool {
    use sha2::{Digest, Sha256};
    if !preimage.len().is_multiple_of(2) || !preimage.is_ascii() {
        return false;
    }
    let bytes: Option<Vec<u8>> = (0..preimage.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&preimage[i..i + 2], 16).ok())
        .collect();
    bytes.is_some_and(|b| hex(&Sha256::digest(b)) == payment_hash)
}

/// The members of a `swap.swaps` record the hold reads; any others, values this version
/// doesn't know included, are left alone.
#[derive(Deserialize)]
struct RecordHold {
    provider: String,
    commit: Option<KeptMessage>,
    final_at: Option<String>,
}

/// The write that holds the commit the `swap.swaps` record `json` holds, for the own app
/// `app_id` that learns of the swap from the record: none for a final record, or one whose
/// commit or provider doesn't read. A commit another own app wrote is held as
/// [`Held::other_app`]: its contract is that app's to record. An app completing an uploaded
/// record recovers the contract with `swap.status_request` (swap spec Section 6, "Verified
/// on use"), whose answer it keeps under its own hold.
pub fn hold_from_record(json: &[u8], app_id: &[u8; 16]) -> Option<LocalWrite> {
    let record: RecordHold = serde_json::from_slice(json).ok()?;
    if record.final_at.is_some() {
        return None;
    }
    let provider = pubky_key(&record.provider).ok()?;
    let kept = record.commit?;
    let message = unb64(&kept.msg).ok()?;
    let commit = Chained::<Commit>::parse(&message).ok()?;
    let mine = Sender {
        identity: commit.from,
        app_id: *app_id,
    }
    .app_id_text();
    let mut held = Held::commit(&commit.body, &provider);
    held.other_app = kept.app_id != mine;
    hold(&commit.hash, &held).ok()
}

/// Whether the contract `kept` carries is a valid contract from `provider` to `owner` that
/// answers the commit `of`.
fn contract_answers(kept: &KeptMessage, of: &[u8; 32], provider: &str, owner: &[u8; 32]) -> bool {
    unb64(&kept.msg)
        .ok()
        .and_then(|json| Chained::<Contract>::parse(&json).ok())
        .is_some_and(|c| c.refs.first() == Some(of) && b64(&c.from) == provider && &c.to == owner)
}

/// The outcome of a store read or write that failed: retried when the store may recover.
fn store_failed<E>(error: E) -> Outcome
where
    StoreFailure: TryFrom<E>,
{
    match StoreFailure::try_from(error) {
        Ok(failure) => Outcome::Retry(failure),
        Err(_) => Outcome::Drop {
            reason: "swap spec Section 6: the message can't be kept".into(),
        },
    }
}

/// A received message as the receive step keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Received {
    /// The kind's wire name.
    pub kind: String,
    /// The sender identity, base64url.
    pub sender: String,
    /// The message as swap spec Section 6 keeps it.
    pub kept: KeptMessage,
    /// The inbox generation it was read at.
    pub generation: u64,
    /// Its `seq` in that generation.
    pub seq: u64,
    /// When the inbox accepted it, service time in Unix milliseconds.
    #[serde(default)]
    pub accepted_at_ms: u64,
}

/// Check the permissions of an app's own certificate against its swap scopes (swap spec Section
/// 2): it holds at least what each swap scope it carries needs. One it holds beyond them is no
/// reason to refuse it, since a later signer may give a scope more permissions; only
/// [`SwapProtocol::check_approval`] refuses that. Another app's certificate is never checked
/// with this: a reader asks only for the scope its use names.
///
/// # Errors
///
/// The rule it breaks.
pub fn check_certificate(cert: &AppCert) -> Result<(), String> {
    let scopes: Vec<&str> = cert.scopes().iter().map(String::as_str).collect();
    let needed = permissions_for(&scopes);
    if !needed.iter().all(|p| cert.permissions().contains(p)) {
        return Err(
            "swap spec Section 2: the certificate lacks a permission its swap scopes need".into(),
        );
    }
    if scopes
        .iter()
        .any(|s| is_own_root(s) && SwapScope::parse(s).is_none())
    {
        return Err(
            "swap spec Section 2: a scope under the swap roots the protocol doesn't define".into(),
        );
    }
    Ok(())
}

/// The permissions the scopes beside `swap` need, by the tables of the protocols that define
/// them (Dispatch wire 3.1).
pub type PermissionsBeside = fn(&[&str]) -> Vec<Permission>;

/// The `swap` protocol as a Dispatch client runs it, to register in the app's protocol set.
#[derive(Clone, Copy, Debug, Default)]
pub struct SwapProtocol {
    owner: Option<PermissionsBeside>,
}

impl SwapProtocol {
    /// The protocol for an app of either scope. Beside another protocol's scope it checks only
    /// the permissions swap needs, since it can't tell what the other one adds.
    pub fn new() -> Self {
        Self::default()
    }

    /// The protocol for a wallet, which owns swaps and never provides them: its own
    /// certificate never holds `swap_provide`, and once it holds `swap`, it holds at least the
    /// permissions its scopes need, `beside` giving those of the scopes that aren't swap's.
    /// The client checks it at a join, a load, a restore and a renewal. One without `swap`
    /// passes: an installed wallet registers the protocol before its signer grants the scope.
    pub fn owner(beside: PermissionsBeside) -> Self {
        Self {
            owner: Some(beside),
        }
    }

    /// Check a certificate the signer has just approved, before the app joins with it (swap
    /// spec Section 2, "Permissions are checked where a certificate is issued"): it passes the
    /// check of the app's own certificate, and once it holds a swap scope, it holds no
    /// permission its scopes don't need. [`SwapProtocol::new`] can tell that only of a
    /// certificate with no scope but swap's.
    ///
    /// Only for an approval: a certificate the app holds or renews into may hold more.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn check_approval(&self, cert: &AppCert) -> Result<(), String> {
        self.check_own_certificate(cert)?;
        let holds_swap = cert.scopes().iter().any(|s| SwapScope::parse(s).is_some());
        match self.needed(cert) {
            Some(needed) if holds_swap && cert.permissions() != needed.as_slice() => Err(
                "Dispatch wire 3.1: the certificate's permissions are not its scopes' union".into(),
            ),
            _ => Ok(()),
        }
    }

    /// The permissions all scopes of `cert` need, in the order a certificate lists them, or
    /// `None` when it carries a scope whose needs this protocol can't tell.
    fn needed(&self, cert: &AppCert) -> Option<Vec<Permission>> {
        let (own, others): (Vec<&str>, Vec<&str>) = cert
            .scopes()
            .iter()
            .map(String::as_str)
            .partition(|s| SwapScope::parse(s).is_some());
        let others = match self.owner {
            Some(beside) => beside(&others),
            None if others.is_empty() => Vec::new(),
            None => return None,
        };
        let own = permissions_for(&own);
        let needed = Permission::ALL.into_iter();
        Some(
            needed
                .filter(|p| own.contains(p) || others.contains(p))
                .collect(),
        )
    }
}

impl Protocol for SwapProtocol {
    fn name(&self) -> String {
        PROTOCOL.to_owned()
    }

    /// The app's own certificate passes the permission rule of swap spec Section 2, and a
    /// wallet's the stricter one of [`SwapProtocol::owner`].
    fn check_own_certificate(&self, cert: &AppCert) -> Result<(), String> {
        check_certificate(cert)?;
        if self.owner.is_none() {
            return Ok(());
        }
        if cert.holds_scope(SwapScope::SwapProvide.name()) {
            return Err("swap spec Section 2: a wallet never provides swaps".into());
        }
        // An installed wallet registers the protocol first and renews into `swap` after:
        // until then the certificate is the other protocols' to judge.
        if !cert.holds_scope(SwapScope::Swap.name()) {
            return Ok(());
        }
        let needed = self.needed(cert).unwrap_or_default();
        if !needed.iter().all(|p| cert.permissions().contains(p)) {
            return Err(
                "Dispatch wire 3.1: the certificate lacks a permission its scopes need".into(),
            );
        }
        Ok(())
    }

    /// The protocol's member of the app record (swap spec Section 3) describes a provider's
    /// quote endpoint, so a certificate without `swap_provide` removes it.
    fn member_for(
        &self,
        member: Option<&Map<String, Value>>,
        ask: RecordExpiry,
        cert: &AppCert,
    ) -> (Option<Map<String, Value>>, RecordExpiry) {
        if cert.holds_scope(SwapScope::SwapProvide.name()) {
            (member.cloned(), ask)
        } else {
            (None, ask)
        }
    }

    /// `swap` has Shared Data Keys, for `swap.swaps`; `swap_provide` has none.
    fn has_keys(&self, scope: &str) -> bool {
        SwapScope::parse(scope).is_some_and(SwapScope::has_keys)
    }

    /// No kind goes between own apps; they share state through `swap.swaps` and the claim
    /// (swap spec Section 2).
    fn sent_between_own_apps(&self, _kind: &str) -> bool {
        false
    }

    /// Check 8 (Dispatch wire 5.1): a kind that travels on the Dispatch, sent under the scope
    /// that sends it and received under the one that receives it (swap spec Section 2, 5).
    /// Nothing else the sender's certificate lists or lacks counts, so one a later version
    /// issues still sends.
    fn check_scopes(
        &self,
        message: &Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        let Some(kind) = Kind::parse(&message.kind) else {
            return Err("swap spec Section 5: a kind the protocol doesn't define".into());
        };
        if !kind.on_dispatch() {
            return Err("swap spec Section 4: a quote endpoint kind on the Dispatch".into());
        }
        self.check_own_certificate(own)?;
        if !sender.holds_scope(kind.sender().name()) || !own.holds_scope(kind.recipient().name()) {
            return Err("swap spec Section 2: a kind these scopes don't send or receive".into());
        }
        Ok(())
    }

    /// The Dispatch kinds the certificate's scopes receive (swap spec Section 2), for the app's
    /// own record. Another app's certificate is asked with [`Protocol::receives`].
    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        if check_certificate(cert).is_err() {
            return Vec::new();
        }
        Kind::ALL
            .into_iter()
            .filter(|k| k.on_dispatch() && cert.holds_scope(k.recipient().name()))
            .map(|k| k.as_str().to_owned())
            .collect()
    }

    /// Another app's certificate takes a kind by the scope that receives it alone (swap spec
    /// Section 2), so a message still goes to one a later version issued.
    fn receives(&self, kind: &str, cert: &AppCert) -> bool {
        Kind::parse(kind)
            .is_some_and(|kind| kind.on_dispatch() && cert.holds_scope(kind.recipient().name()))
    }

    /// Check 10 (Dispatch wire 5.1): the body's rules and size for its kind (swap spec
    /// Section 5), and an answer names what it answers in `refs[0]`.
    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        let kind = Kind::parse(&message.message.kind)
            .ok_or_else(|| "swap spec Section 5: a kind the protocol doesn't define".to_owned())?;
        if kind.answers() && message.message.refs.is_empty() {
            return Err("swap spec Section 5: an answer without `refs[0]`".into());
        }
        kinds::check_body(kind, &message.message.body, message.plaintext.json().len())
            .map_err(|e| e.to_string())
    }

    /// Keep the message, in the batch that moves the cursor (Dispatch spec 8.2).
    fn receive(&self, message: &ReceivedMessage, cx: &mut ReceiveContext<'_>) -> Outcome {
        let plaintext = &message.plaintext;
        let Ok(cert) = serde_json::to_value(message.cert.signed()) else {
            return Outcome::Drop {
                reason: "swap spec Section 6: the certificate can't be kept".into(),
            };
        };
        let received = Received {
            kind: message.message.kind.clone(),
            sender: b64(&message.sender),
            kept: KeptMessage {
                app_id: message.message.from.app_id_text(),
                sig: b64(&plaintext.signature()),
                msg: b64(plaintext.json()),
                cert,
                accepted_at: Some(rfc3339(message.accepted_at_ms)),
            },
            generation: message.generation,
            seq: message.seq,
            accepted_at_ms: message.accepted_at_ms,
        };
        let Ok(value) = serde_json::to_vec(&received) else {
            return Outcome::Drop {
                reason: "swap spec Section 6: the message can't be kept".into(),
            };
        };
        if let Some(kind) = Kind::parse(&received.kind) {
            if kind.sender() == SwapScope::SwapProvide {
                return keep_answer(message, kind, &received, value, cx);
            }
        }
        let key = [
            INBOX_PREFIX,
            format!("{:020}/{:020}", message.generation, message.seq).as_bytes(),
        ]
        .concat();
        match cx.local(LocalWrite::Put { key, value }) {
            Ok(()) => Outcome::Apply(Effect::default()),
            Err(error) => store_failed(error),
        }
    }

    /// Hold the commit of each `swap.swaps` record observed, in the read that brings it
    /// ([`hold_from_record`]), so its answers later in the read are kept.
    fn observe_record(
        &self,
        observation: &RecordObservation<'_>,
        context: &ReceiveContext<'_>,
    ) -> Result<Vec<LocalWrite>, StoreFailure> {
        if observation.record.collection != collection::SWAPS {
            return Ok(Vec::new());
        }
        let RecordContent::Value(bytes) = &observation.record.content else {
            return Ok(Vec::new());
        };
        Ok(hold_from_record(bytes, &context.app_id())
            .into_iter()
            .collect())
    }

    /// No re-send queue yet: entries the app can't read are asked for again by the owner's
    /// status and list requests, which return the whole chain from quote to contract (swap
    /// spec Section 9).
    fn resend_needed(&self, _needed: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
        Ok(Vec::new())
    }

    /// As [`Protocol::resend_needed`].
    fn missed(&self, _missed: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
        Ok(Vec::new())
    }

    /// The backup's local state, with [`RESTORED_KEY`] in the same commit.
    fn restore_layer(
        &self,
        layer: Option<&ProtocolLayer>,
        _restoring: &RestoreContext<'_>,
    ) -> Result<Vec<LocalWrite>, String> {
        let state = match layer {
            Some(layer) => decode_local_state(&layer.data)
                .ok_or_else(|| String::from("the layer doesn't read as local state"))?,
            None => Vec::new(),
        };
        let restored = LocalWrite::Put {
            key: RESTORED_KEY.to_vec(),
            value: Vec::new(),
        };
        Ok(state
            .into_iter()
            .filter(|(key, _)| key != RESTORED_KEY)
            .map(|(key, value)| LocalWrite::Put { key, value })
            .chain([restored])
            .collect())
    }

    /// `swap.swaps` (swap spec Section 6).
    fn collections(&self) -> Vec<Collection> {
        vec![collection::collection()]
    }
}

/// Keep a provider's answer in the slots it fills for the commit or request its `refs[0]`
/// names (swap spec Section 6, "What the owner keeps from its inbox"). An answer to nothing
/// held, from another sender than the provider it went to, or of a kind that can't answer
/// what is held, is consumed with no processed pair; one the slots already hold, or a status
/// that the kept one supersedes (a later acceptance time, or the same one and a later feed
/// position), keeps its pair and changes nothing.
fn keep_answer(
    message: &ReceivedMessage,
    kind: Kind,
    received: &Received,
    value: Vec<u8>,
    cx: &mut ReceiveContext<'_>,
) -> Outcome {
    // `check_body` refuses an answer without `refs[0]`.
    let Some(of) = message.message.refs.first() else {
        return Outcome::Drop {
            reason: "swap spec Section 5: an answer without `refs[0]`".into(),
        };
    };
    let held: Held = match cx.local_get(&held_key(of)) {
        Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
            Ok(held) => held,
            // The app's own value is corrupt: the entry waits and is tried again, as the
            // store's other failures for an entry are.
            Err(_) => return Outcome::Retry(StoreFailure::of_entry(StoreError::Corrupt)),
        },
        Ok(None) => return Outcome::Consume,
        Err(error) => return store_failed(error),
    };
    // Only the provider the commit or request went to answers it (swap spec Section 6,
    // "Verified on use"): another admitted sender can't fill its slots.
    if held.provider != received.sender {
        return Outcome::Consume;
    }
    let mut roles = Vec::with_capacity(3);
    match (held.kind, kind) {
        (HeldKind::Commit, Kind::Contract) if !held.other_app => roles.push(Role::Contract),
        // Another own app's contract is that app's to record: processed with no effect.
        (HeldKind::Commit, Kind::Contract) => {}
        (HeldKind::Commit, Kind::Refusal) => roles.push(Role::Refusal),
        (HeldKind::Commit, Kind::Status) => {
            roles.push(Role::Status);
            let status = serde_json::from_value::<Status>(serde_json::Value::Object(
                message.message.body.clone(),
            ));
            if let Ok(status) = status {
                // A contract carried in a status is kept as the commit's contract too, so a
                // later status can't take it away.
                if !held.other_app
                    && status
                        .contract
                        .as_ref()
                        .is_some_and(|c| contract_answers(c, of, &held.provider, &cx.identity()))
                {
                    roles.push(Role::Contract);
                }
                if let (Some(preimage), Some(payment_hash)) =
                    (status.preimage.as_deref(), held.payment_hash.as_deref())
                {
                    if preimage_matches(preimage, payment_hash) {
                        roles.push(Role::Preimage);
                    }
                }
            }
        }
        (HeldKind::StatusRequest, Kind::Status | Kind::Refusal)
        | (HeldKind::ListRequest, Kind::List | Kind::Refusal) => roles.push(Role::Answer),
        _ => return Outcome::Consume,
    }
    for role in roles {
        let key = answer_key(of, role);
        let replace = match cx.local_get(&key) {
            Ok(None) => true,
            // A later status or refusal replaces the kept one, and on the same acceptance
            // time one later in the feed; an earlier one changes nothing. A refusal that
            // shows the commit made no swap stays for the record, and replaces any other.
            Ok(Some(kept)) if matches!(role, Role::Status | Role::Refusal) => {
                serde_json::from_slice::<Received>(&kept).map_or(true, |kept| {
                    if role == Role::Refusal {
                        if made_no_swap(&kept.kept) {
                            return false;
                        }
                        if made_no_swap(&received.kept) {
                            return true;
                        }
                    }
                    kept.accepted_at_ms < received.accepted_at_ms
                        || (kept.accepted_at_ms == received.accepted_at_ms
                            && cx.received_order(position(&kept), position(received))
                                == Some(std::cmp::Ordering::Less))
                })
            }
            Ok(Some(_)) => false,
            Err(error) => return store_failed(error),
        };
        if replace {
            if let Err(error) = cx.local(LocalWrite::Put {
                key,
                value: value.clone(),
            }) {
                return store_failed(error);
            }
        }
    }
    Outcome::Apply(Effect::default())
}

#[cfg(test)]
mod tests {
    // Fixed test state, where a failure is a test failure.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use pubky_dispatch_client::testing::{issue_cert, AppSpec, Seeds, TestIdentity, START_MS};
    use pubky_dispatch_core::message::Sender;
    use pubky_dispatch_core::scopes::Permission;

    use super::*;

    fn cert(app: &str, scopes: &[&str], permissions: &[Permission]) -> AppCert {
        let identity = TestIdentity::new(&Seeds::default(), "owner");
        let keys = identity.app_keys(app);
        let spec = AppSpec::new(scopes).with_permissions(permissions);
        issue_cert(identity.key(), &keys, &spec, START_MS).unwrap()
    }

    fn app(scope: &str) -> AppCert {
        cert(scope, &[scope], &permissions_for(&[scope]))
    }

    fn message(kind: Kind) -> Message {
        let sender = Sender {
            identity: [3; 32],
            app_id: [4; 16],
        };
        Message::new(
            kind.as_str(),
            sender,
            [5; 32],
            START_MS,
            vec![[1; 32]],
            Map::new(),
        )
        .unwrap()
    }

    fn held_from(record: serde_json::Value, app_id: [u8; 16]) -> Option<Held> {
        match hold_from_record(record.to_string().as_bytes(), &app_id)? {
            LocalWrite::Put { value, .. } => serde_json::from_slice(&value).ok(),
            _ => None,
        }
    }

    fn record(commit_app: [u8; 16]) -> serde_json::Value {
        let commit = serde_json::json!({"quote_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
            "lock_profile": "p2wsh", "owner_ref": "bitkit-swap-v4:t", "claim_pubkey":
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            "payment_hash": "8ad1e5f1d0b8f5a39a4e1f0a6b7e4f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f70"});
        let sender = Sender {
            identity: [3; 32],
            app_id: commit_app,
        };
        let json = Message::new(
            "swap.commit",
            sender,
            [5; 32],
            START_MS,
            vec![],
            commit.as_object().cloned().unwrap(),
        )
        .unwrap()
        .to_json()
        .unwrap();
        serde_json::json!({"provider": pubky_dispatch_core::enc::pubky_id(&[5; 32]),
            "commit": {"app_id": sender.app_id_text(), "sig": "s", "msg": b64(&json),
                "cert": {}, "accepted_at": null}})
    }

    #[test]
    fn test_client_record_hold_marks_another_app_s_commit() {
        // This app's own commit: it keeps the contract.
        assert!(!held_from(record([4; 16]), [4; 16]).unwrap().other_app);
        // Another own app's: that app records the contract.
        assert!(held_from(record([4; 16]), [6; 16]).unwrap().other_app);
        // A final record holds nothing.
        let mut done = record([4; 16]);
        done["final_at"] = serde_json::json!("2026-01-01T00:00:00.000Z");
        assert_eq!(held_from(done, [4; 16]), None);
    }

    #[test]
    fn test_client_certificate_permission_rule() {
        assert_eq!(check_certificate(&app("swap")), Ok(()));
        assert_eq!(check_certificate(&app("swap_provide")), Ok(()));
        let without_reply = cert(
            "w",
            &["swap"],
            &[Permission::ClaimsRead, Permission::ClaimsWrite],
        );
        assert!(check_certificate(&without_reply).is_err());
        let undefined = cert("w", &["swap", "swap_x"], &permissions_for(&["swap"]));
        assert!(check_certificate(&undefined).is_err());
    }

    #[test]
    fn test_client_kinds_go_only_between_their_scopes() {
        let protocol = SwapProtocol::new();
        for kind in Kind::ALL.into_iter().filter(|k| k.on_dispatch()) {
            let (sender, recipient) = (app(kind.sender().name()), app(kind.recipient().name()));
            assert_eq!(
                protocol.check_scopes(&message(kind), &sender, &recipient),
                Ok(())
            );
            assert!(protocol
                .check_scopes(&message(kind), &recipient, &sender)
                .is_err());
        }
        let contract = message(Kind::Contract);
        assert!(protocol
            .check_scopes(&contract, &app("swap"), &app("swap"))
            .is_err());
        let rfq = message(Kind::Rfq);
        assert!(protocol
            .check_scopes(&rfq, &app("swap"), &app("swap_provide"))
            .is_err());
    }

    #[test]
    fn test_client_swap_beside_another_protocol_still_needs_its_permissions() {
        let partial = cert(
            "w",
            &["swap", "other"],
            &[Permission::ClaimsRead, Permission::ClaimsWrite],
        );
        assert!(check_certificate(&partial).is_err());
        let full = cert("w", &["swap", "other"], &permissions_for(&["swap"]));
        assert_eq!(check_certificate(&full), Ok(()));
        let protocol = SwapProtocol::new();
        let commit = message(Kind::Commit);
        let desk = app("swap_provide");
        assert_eq!(protocol.check_scopes(&commit, &full, &desk), Ok(()));
        assert!(protocol
            .check_scopes(&message(Kind::Contract), &desk, &partial)
            .is_err());
    }

    #[test]
    fn test_client_other_app_needs_only_the_scope_the_kind_names() {
        let protocol = SwapProtocol::new();
        let desk = app("swap_provide");
        let needed = permissions_for(&["swap"]);
        let senders = [
            cert("w", &["swap"], &Permission::ALL),
            cert("w", &["swap", "swap_later"], &needed),
            cert("w", &["swap"], &[Permission::ReplyAdd]),
        ];
        for sender in senders {
            let commit = protocol.check_scopes(&message(Kind::Commit), &sender, &desk);
            assert_eq!(commit, Ok(()));
            assert!(protocol.receives("swap.contract", &sender));
            assert!(!protocol.receives("swap.commit", &sender));
            assert!(!protocol.receives("swap.quote", &sender));
        }
        let other = cert("w", &["swap_later"], &Permission::ALL);
        assert!(protocol
            .check_scopes(&message(Kind::Commit), &other, &desk)
            .is_err());
    }

    #[test]
    fn test_client_owner_needs_the_permissions_of_all_its_scopes() {
        // The other protocol's table: `notes` needs `lists.read`.
        fn beside(scopes: &[&str]) -> Vec<Permission> {
            if scopes.contains(&"notes") {
                vec![Permission::ListsRead]
            } else {
                Vec::new()
            }
        }
        let wallet = SwapProtocol::owner(beside);
        let mut exact = permissions_for(&["swap"]);
        exact.push(Permission::ListsRead);
        let exact: Vec<Permission> = Permission::ALL
            .into_iter()
            .filter(|p| exact.contains(p))
            .collect();
        let good = cert("w", &["notes", "swap"], &exact);
        assert_eq!(wallet.check_own_certificate(&good), Ok(()));
        assert_eq!(wallet.check_approval(&good), Ok(()));
        assert!(!wallet.accepts(&good).is_empty());
        // One with a permission neither scope needs, as a later signer may issue at a renewal,
        // still runs swaps. Only an approval refuses it.
        let surplus = cert("w", &["notes", "swap"], &Permission::ALL);
        assert_eq!(wallet.check_own_certificate(&surplus), Ok(()));
        assert_eq!(wallet.accepts(&surplus), wallet.accepts(&good));
        let contract = message(Kind::Contract);
        let desk = app("swap_provide");
        assert_eq!(wallet.check_scopes(&contract, &desk, &surplus), Ok(()));
        assert!(wallet.check_approval(&surplus).is_err());
        // One the other scope needs is missing.
        let short = cert("w", &["notes", "swap"], &permissions_for(&["swap"]));
        assert!(wallet.check_own_certificate(&short).is_err());
        assert!(wallet.check_approval(&short).is_err());
        // An installed wallet registers the protocol before it is granted `swap`.
        let before = cert("w", &["notes"], &[Permission::ListsRead]);
        assert_eq!(wallet.check_own_certificate(&before), Ok(()));
        assert_eq!(wallet.check_approval(&before), Ok(()));
        // Until then, what it holds beyond its scopes is the other protocols' to judge.
        let others = cert("w", &["notes"], &Permission::ALL);
        assert_eq!(wallet.check_approval(&others), Ok(()));
        assert!(wallet.accepts(&before).is_empty());
        // A provider's certificate receives the kinds a wallet sends, whatever else it holds.
        let needed = permissions_for(&["swap_provide"]);
        for provider in [
            app("swap_provide"),
            cert("p", &["swap_provide"], &Permission::ALL),
            cert("p", &["swap_provide", "swap_later"], &needed),
        ] {
            assert!(wallet.receives("swap.commit", &provider));
            assert!(!wallet.receives("swap.contract", &provider));
        }
        // A wallet never provides.
        assert_eq!(wallet.check_own_certificate(&app("swap")), Ok(()));
        assert!(wallet.check_own_certificate(&app("swap_provide")).is_err());
        let both = cert("w", &["swap", "swap_provide"], &Permission::ALL);
        assert!(wallet.check_own_certificate(&both).is_err());
    }

    #[test]
    fn test_client_approval_of_an_app_of_either_scope() {
        let protocol = SwapProtocol::new();
        for scope in ["swap", "swap_provide"] {
            assert_eq!(protocol.check_approval(&app(scope)), Ok(()));
            let surplus = cert("w", &[scope], &Permission::ALL);
            assert_eq!(protocol.check_own_certificate(&surplus), Ok(()));
            assert!(protocol.check_approval(&surplus).is_err());
            // What the other protocol's scope needs is not known here.
            let beside = cert("w", &["other", scope], &Permission::ALL);
            assert_eq!(protocol.check_approval(&beside), Ok(()));
        }
    }

    #[test]
    fn test_client_member_for_needs_swap_provide() {
        let member = Map::from_iter([("endpoint".to_owned(), Value::from("https://desk"))]);
        let ask = RecordExpiry::Never;
        let (kept, _) = SwapProtocol::new().member_for(Some(&member), ask, &app("swap_provide"));
        assert_eq!(kept, Some(member.clone()));
        let (dropped, _) = SwapProtocol::new().member_for(Some(&member), ask, &app("swap"));
        assert_eq!(dropped, None);
    }
}

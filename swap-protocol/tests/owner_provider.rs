//! An owner and a provider, each on its own Dispatch, run first contact, a commit and a
//! contract over the Dispatch (swap spec Sections 4 and 5), on the client's in-process test
//! Dispatch.

// Fixed test state, where a failure is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use pubky_dispatch_client::app::{
    App, AppConfig, AppEvent, Delivery, LocalWrite, OutgoingMessage, RecordTarget,
    MAX_CURSOR_DEFER_MS,
};
use pubky_dispatch_client::clock::{Clock, TestClock};
use pubky_dispatch_client::store::{MemoryStore, StateStore};
use pubky_dispatch_client::testing::{
    issue_cert, AppSpec, ProtocolSpec, Router, Seeds, TestHomeserver, TestIdentity, TestSigner,
    START_MS,
};
use pubky_dispatch_client::transport::Transport;
use pubky_dispatch_core::enc::{b64, hash, pubky_id};
use pubky_dispatch_core::message::{Message, Sender};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{ListedApp, RenewedCert};
use pubky_dispatch_core::scopes::Permission;
use serde_json::{json, Map, Value};
use swap_protocol::client::{
    answer_key, answer_prefix, end_restore, held_key, hold, release, take, Held, Received, Role,
    ANSWER_PREFIX, INBOX_PREFIX, RESTORED_KEY,
};
use swap_protocol::kinds::{
    check_contract, uuid_bytes, ChainKind, Chained, Commit, Contract, Kind, Quote,
};
use swap_protocol::scopes::permissions_for;
use swap_protocol::{collection, SwapProtocol};

const QID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const SID: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
const KEY: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const PAYMENT_HASH: &str = "8ad1e5f1d0b8f5a39a4e1f0a6b7e4f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f70";

fn spec() -> ProtocolSpec {
    ProtocolSpec {
        name: "swap".into(),
        keyed_scopes: vec!["swap".into()],
        collections: vec![collection::collection()],
        accepts: Kind::ALL
            .iter()
            .filter(|k| k.on_dispatch())
            .map(|k| k.as_str().to_owned())
            .collect(),
    }
}

struct World {
    owner: TestSigner,
    provider: TestSigner,
    router: Arc<Router>,
    clock: Arc<TestClock>,
}

impl World {
    fn new() -> Self {
        let seeds = Seeds::default();
        let clock = Arc::new(TestClock::new(START_MS));
        let homeserver = Arc::new(TestHomeserver::new());
        let signer = |name: &str, origin: &str| {
            TestSigner::at(
                TestIdentity::new(&seeds, name),
                origin,
                Arc::clone(&clock),
                Arc::clone(&homeserver),
                spec(),
            )
        };
        let owner = signer("owner", "https://owner-dispatch.example");
        let provider = signer("provider", "https://provider-dispatch.example");
        let router = Arc::new(Router::new());
        router.add_dispatch(owner.origin(), owner.dispatch());
        router.add_dispatch(provider.origin(), provider.dispatch());
        Self {
            owner,
            provider,
            router,
            clock,
        }
    }

    async fn join(
        &self,
        signer: &TestSigner,
        name: &str,
        scope: &str,
        permissions: &[Permission],
    ) -> Result<App, String> {
        let keys = signer.identity().app_keys(name);
        let app = AppSpec::new(&[scope]).with_permissions(permissions);
        let request = signer.approve(&keys, &app).map_err(|e| e.to_string())?;
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let env = signer.env_with(store, Arc::clone(&self.router) as Arc<dyn Transport>);
        let config = AppConfig {
            cursor_defer_ms: MAX_CURSOR_DEFER_MS,
            ..AppConfig::default()
        };
        // The wallet runs the owner's protocol, as a real one does, against a provider's.
        let protocol = if scope == "swap" {
            SwapProtocol::owner(|_| Vec::new())
        } else {
            SwapProtocol::new()
        };
        App::join(env, Arc::new(protocol), config, request)
            .await
            .map_err(|e| e.to_string())
    }

    async fn owner_app(&self) -> App {
        self.join(&self.owner, "wallet", "swap", &permissions_for(&["swap"]))
            .await
            .unwrap()
    }

    async fn provider_app(&self) -> App {
        self.join(
            &self.provider,
            "desk",
            "swap_provide",
            &permissions_for(&["swap_provide"]),
        )
        .await
        .unwrap()
    }
}

fn body(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn quote() -> Value {
    json!({"quote_id": QID, "dir": "reverse", "from": "btc-lightning-bolt11", "to": "btc-regtest-p2wpkh",
        "amount_sat": "20000", "service_fee_sat": "150", "onchain_fee_sat": "558", "total_sat": "20708",
        "fee_rate_sat_vb": 2, "htlc_timeout_blocks": 144, "required_confirmations": 1,
        "fund_within_secs": 600, "lock_profiles": ["p2wsh"], "valid_until": START_MS / 1000 + 300})
}

fn commit() -> Value {
    json!({"quote_id": QID, "lock_profile": "p2wsh", "payment_hash": PAYMENT_HASH,
        "owner_ref": "bitkit-swap-v4:test", "claim_pubkey": KEY})
}

fn contract() -> Value {
    json!({"quote_id": QID, "swap_id": SID, "lock_profile": "p2wsh", "onchain_amount_sat": "20000",
        "timeout_block_height": 1144, "provider_pubkey": KEY,
        "lock": {"address": "bcrt1qexample", "script": "63a820"}, "invoice": "lnbcrt207080n1example"})
}

async fn send(app: &mut App, message: OutgoingMessage) -> (Delivery, [u8; 32]) {
    let signed = app.sign_message(message).unwrap();
    let sent = signed.hash();
    let msg_id = app.queue_signed(signed).await.unwrap();
    (app.flush_message(&msg_id).await.unwrap().unwrap(), sent)
}

/// Sign `message`, hold it as `held` before it is queued, then send it.
async fn send_held(app: &mut App, message: OutgoingMessage, held: &Held) -> (Delivery, [u8; 32]) {
    let signed = app.sign_message(message).unwrap();
    let sent = signed.hash();
    app.protocol_commit("swap", &[hold(&sent, held).unwrap()])
        .await
        .unwrap();
    let msg_id = app.queue_signed(signed).await.unwrap();
    (app.flush_message(&msg_id).await.unwrap().unwrap(), sent)
}

/// The answer kept for `of` in `role`.
async fn slot(app: &App, of: &[u8; 32], role: Role) -> Option<Received> {
    app.protocol_get("swap", &answer_key(of, role))
        .await
        .unwrap()
        .filter(|v| !v.is_empty())
        .map(|v| serde_json::from_slice(&v).unwrap())
}

/// Every kept answer.
async fn answers(app: &App) -> usize {
    app.protocol_scan("swap", ANSWER_PREFIX)
        .await
        .unwrap()
        .len()
}

async fn inbox(app: &App) -> Vec<Received> {
    app.protocol_scan("swap", INBOX_PREFIX)
        .await
        .unwrap()
        .into_iter()
        .map(|kv| serde_json::from_slice(&kv.1).unwrap())
        .collect()
}

fn chained<T: ChainKind>(received: &Received) -> Chained<T> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&received.kept.msg)
        .unwrap();
    let read = Chained::<T>::parse(&bytes).unwrap();
    assert_eq!(received.kind, T::KIND.as_str());
    read
}

#[tokio::test]
async fn test_flow_first_contact_commit_and_contract() {
    let w = World::new();
    let mut wallet = w.owner_app().await;
    let mut desk = w.provider_app().await;
    let owner = w.owner.identity().public();
    let provider = w.provider.identity().public();

    // The provider registers a one-use code for its quote (swap spec Section 4.3); the owner
    // writes its reply grant before the first append (Section 4.4).
    let code = desk
        .register_invite_code(START_MS + 300_000, 1)
        .await
        .unwrap();
    wallet.invite(&provider).await.unwrap();

    // The commit names the quote, carries the code, and is admitted on it.
    let quote_hash = hash(quote().to_string().as_bytes());
    let mut message = OutgoingMessage::new(provider, Kind::Commit.as_str(), body(commit()));
    message.refs = vec![quote_hash];
    message.invite_code = Some(code.code.clone());
    let held = Held::commit(
        &serde_json::from_value::<Commit>(commit()).unwrap(),
        &provider,
    );
    let (delivery, commit_hash) = send_held(&mut wallet, message, &held).await;
    assert!(
        matches!(delivery, Delivery::Accepted { .. }),
        "{delivery:?}"
    );

    // The provider's receive step keeps it, with what it needs to verify it later.
    desk.receive_and_look_up(None).await.unwrap();
    let got = inbox(&desk).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].kind, "swap.commit");
    assert!(got[0].kept.accepted_at.is_some());
    // The kept app ID is the Dispatch's text form, as the message and certificate name it.
    let sender = pubky_dispatch_core::message::Sender {
        identity: owner,
        app_id: wallet.cert().body().app_id,
    };
    assert_eq!(got[0].kept.app_id, sender.app_id_text());
    let kept_commit: Chained<Commit> = chained(&got[0]);

    // The contract answers the commit; the owner's reply grant admits it.
    let mut message = OutgoingMessage::new(owner, Kind::Contract.as_str(), body(contract()));
    message.refs = vec![commit_hash];
    let (delivery, _) = send(&mut desk, message).await;
    assert!(
        matches!(delivery, Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    wallet.receive_and_look_up(None).await.unwrap();
    // The owner keeps it in the commit's contract slot, not in the inbox.
    assert!(inbox(&wallet).await.is_empty());
    let got = [slot(&wallet, &commit_hash, Role::Contract).await.unwrap()];
    assert_eq!(got[0].kind, "swap.contract");

    // The kept contract passes the contract checks against the commit and the quote, its
    // hash chain included.
    let q = Chained {
        body: serde_json::from_value::<Quote>(quote()).unwrap(),
        from: provider,
        to: owner,
        refs: vec![],
        hash: quote_hash,
    };
    let kept_contract: Chained<Contract> = chained(&got[0]);
    assert_eq!(check_contract(&kept_contract, &kept_commit, &q), Ok(()));

    // A contract that answers a commit the owner doesn't hold is consumed: nothing is kept,
    // and the cursor moves past it (swap spec Section 6, "What the owner keeps from its
    // inbox").
    let mut message = OutgoingMessage::new(owner, Kind::Contract.as_str(), body(contract()));
    message.refs = vec![[9; 32]];
    send(&mut desk, message).await;
    let before = wallet.cursor();
    wallet.receive_and_look_up(None).await.unwrap();
    assert!(wallet.cursor() > before);
    assert_eq!(answers(&wallet).await, 1);
    assert!(inbox(&wallet).await.is_empty());

    // A second contract for the held commit leaves the first one in its slot.
    let mut second = contract();
    second["timeout_block_height"] = json!(1200);
    let mut message = OutgoingMessage::new(owner, Kind::Contract.as_str(), body(second));
    message.refs = vec![commit_hash];
    send(&mut desk, message).await;
    wallet.receive_and_look_up(None).await.unwrap();
    let kept = slot(&wallet, &commit_hash, Role::Contract).await.unwrap();
    assert_eq!(kept.kept.msg, got[0].kept.msg);
    assert_eq!(answers(&wallet).await, 1);
}

#[tokio::test]
async fn test_flow_malformed_commit_is_dropped() {
    let w = World::new();
    let mut wallet = w.owner_app().await;
    let mut desk = w.provider_app().await;
    let provider = w.provider.identity().public();
    desk.invite(&w.owner.identity().public()).await.unwrap();

    let mut bad = commit();
    bad["owner_ref"] = json!("");
    let mut message = OutgoingMessage::new(provider, Kind::Commit.as_str(), body(bad));
    message.refs = vec![[1; 32]];
    let (delivery, _) = send(&mut wallet, message).await;
    assert!(
        matches!(delivery, Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    let before = desk.cursor();
    desk.receive_and_look_up(None).await.unwrap();
    assert!(inbox(&desk).await.is_empty());
    // Dropped, not held for a retry: the cursor moved past it.
    assert!(desk.cursor() > before);
}

#[tokio::test]
async fn test_flow_answer_without_refs_is_dropped() {
    let w = World::new();
    let mut wallet = w.owner_app().await;
    let mut desk = w.provider_app().await;
    desk.invite(&w.owner.identity().public()).await.unwrap();

    let message = OutgoingMessage::new(
        w.provider.identity().public(),
        Kind::Commit.as_str(),
        body(commit()),
    );
    let (delivery, _) = send(&mut wallet, message).await;
    assert!(
        matches!(delivery, Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    let before = desk.cursor();
    desk.receive_and_look_up(None).await.unwrap();
    assert!(inbox(&desk).await.is_empty());
    // Dropped, not held for a retry: the cursor moved past it.
    assert!(desk.cursor() > before);
}

#[tokio::test]
async fn test_flow_app_runs_with_more_permissions_but_not_with_fewer() {
    let w = World::new();
    // The client asks the same at a join and a renewal: only the approval's own check refuses
    // a permission more.
    let wallet = w.join(&w.owner, "wallet", "swap", &Permission::ALL).await;
    let cert = wallet.unwrap().cert().clone();
    let protocol = SwapProtocol::owner(|_| Vec::new());
    assert!(protocol.check_approval(&cert).is_err());
    let fewer = [Permission::ClaimsRead, Permission::ClaimsWrite];
    let joined = w.join(&w.owner, "other", "swap", &fewer).await;
    let error = joined.err().unwrap_or_default();
    assert!(error.contains("swap spec Section 2"), "{error}");
}

/// A renewal is taken when it holds more than the app's scopes need, and the app loads with it.
/// One that lacks a permission they need is not taken.
#[tokio::test]
async fn test_flow_owner_renews_into_more_permissions_but_not_into_fewer() {
    let fewer = [Permission::ClaimsRead, Permission::ClaimsWrite];
    for (permissions, taken) in [(&Permission::ALL[..], true), (&fewer[..], false)] {
        let w = World::new();
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let env = || {
            let transport = Arc::clone(&w.router) as Arc<dyn Transport>;
            w.owner.env_with(Arc::clone(&store), transport)
        };
        let protocol = || Arc::new(SwapProtocol::owner(|_| Vec::new()));
        let keys = w.owner.identity().app_keys("wallet");
        let exact = AppSpec::new(&["swap"]).with_permissions(&permissions_for(&["swap"]));
        let request = w.owner.approve(&keys, &exact).unwrap();
        let mut wallet = App::join(env(), protocol(), AppConfig::default(), request)
            .await
            .unwrap();
        let me = wallet.app_id();
        let old = wallet.cert().hash();

        let spec = AppSpec::new(&["swap"]).with_permissions(permissions);
        let issued_at = w.clock.now_ms() + 1;
        let renewed = issue_cert(w.owner.identity().key(), &keys, &spec, issued_at).unwrap();
        let cert = renewed.signed().clone();
        let put = OpKind::CertPut {
            target_app_id: me,
            cert,
        };
        w.owner.dispatch().signer_op(put).unwrap();
        w.clock.advance_ms(1);
        w.owner
            .next_doc(|body| {
                body.apps.retain(|a| a.app_id != me);
                body.apps.push(ListedApp {
                    app_id: me,
                    cert: renewed.hash(),
                });
                body.renewed.push(RenewedCert {
                    app_id: me,
                    cert: old,
                    until: None,
                });
            })
            .unwrap();
        let events = wallet.receive_and_look_up(None).await.unwrap().events;
        let refused = events.iter().any(
            |e| matches!(e, AppEvent::CertificateRefused { issued_at: at, .. } if *at == issued_at),
        );
        assert_eq!(refused, !taken, "{events:?}");
        let holds = if taken { renewed.hash() } else { old };
        assert_eq!(wallet.cert().hash(), holds);

        drop(wallet);
        let loaded = App::load(env(), protocol(), AppConfig::default(), me).await;
        assert_eq!(loaded.unwrap().cert().hash(), holds);
    }
}

/// An owner and a provider, the owner holding `of` as `held`, the provider admitted to its
/// inbox.
async fn holding(w: &World, of: [u8; 32], held: &Held) -> (App, App) {
    let mut wallet = w.owner_app().await;
    let desk = w.provider_app().await;
    wallet
        .invite(&w.provider.identity().public())
        .await
        .unwrap();
    wallet
        .protocol_commit("swap", &[hold(&of, held).unwrap()])
        .await
        .unwrap();
    (wallet, desk)
}

/// The provider answers `of` with `kind` and `b`, `later_ms` after its last answer; the
/// message's ID.
async fn answer(
    w: &World,
    desk: &mut App,
    later_ms: u64,
    kind: Kind,
    of: [u8; 32],
    b: Value,
) -> String {
    w.clock.advance_ms(later_ms);
    let mut message = OutgoingMessage::new(w.owner.identity().public(), kind.as_str(), body(b));
    message.refs = vec![of];
    let signed = desk.sign_message(message).unwrap();
    let msg_id = desk.queue_signed(signed).await.unwrap();
    let delivery = desk.flush_message(&msg_id).await.unwrap().unwrap();
    assert!(
        matches!(delivery, Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    msg_id
}

/// Whether the owner kept a processed pair for the provider's message `msg_id`: a message
/// consumed has none (Dispatch spec 11). Forgets it.
async fn pair_kept(w: &World, wallet: &mut App, msg_id: &str) -> bool {
    wallet
        .forget_processed("swap", w.provider.identity().public(), msg_id, &[])
        .await
        .unwrap()
}

fn status(state: &str, detail: &str) -> Value {
    json!({"quote_id": QID, "swap_id": SID, "state": state, "detail": detail})
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn submarine_commit(payment_hash: &str) -> Commit {
    serde_json::from_value(json!({"quote_id": QID, "lock_profile": "p2wsh",
        "payment_hash": payment_hash, "owner_ref": "bitkit-swap-v4:test",
        "refund_pubkey": KEY, "invoice": "lnbcrt207080n1example"}))
    .unwrap()
}

/// A message of `kind` from the owner's wallet to the provider, as a record or status keeps it.
fn kept_message(w: &World, kind: Kind, refs: Vec<[u8; 32]>, b: Value) -> Value {
    let (from, to, name) = if kind.sender() == swap_protocol::SwapScope::Swap {
        (&w.owner, w.provider.identity().public(), "wallet")
    } else {
        (&w.provider, w.owner.identity().public(), "desk")
    };
    kept_from(from, name, to, kind, refs, b)
}

fn kept_from(
    from: &TestSigner,
    name: &str,
    to: [u8; 32],
    kind: Kind,
    refs: Vec<[u8; 32]>,
    b: Value,
) -> Value {
    let keys = from.identity().app_keys(name);
    let sender = Sender::of_app(from.identity().public(), &keys);
    let json = Message::new(kind.as_str(), sender, to, START_MS, refs, body(b))
        .unwrap()
        .to_json()
        .unwrap();
    json!({"app_id": sender.app_id_text(), "sig": b64(&[1; 64]), "msg": b64(&json),
        "cert": {"body": "e30", "sig": b64(&[2; 64])}, "accepted_at": "2026-01-01T00:00:00.000Z"})
}

fn carried(kept: &Received) -> Value {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&kept.kept.msg)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn test_flow_owner_keeps_the_latest_status_and_a_matching_preimage() {
    let preimage = "11".repeat(32);
    let w = World::new();
    let provider = w.provider.identity().public();
    let held = Held::commit(&submarine_commit(&sha256_hex(&[0x11; 32])), &provider);
    assert!(held.payment_hash.is_some());
    let of = [7; 32];
    let (mut wallet, mut desk) = holding(&w, of, &held).await;

    // A preimage that doesn't hash to the commit's `payment_hash` isn't kept as one.
    let mut wrong = status("in_transit", "invoice_pending");
    wrong["preimage"] = json!("22".repeat(32));
    answer(&w, &mut desk, 1_000, Kind::Status, of, wrong).await;
    let mut right = status("delivered", "invoice_paid");
    right["preimage"] = json!(preimage);
    answer(&w, &mut desk, 1_000, Kind::Status, of, right).await;
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("delivered", "invoice_paid"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();

    // The latest status is kept, and the status that carried the matching preimage beside it.
    let latest = slot(&wallet, &of, Role::Status).await.unwrap();
    let with_preimage = slot(&wallet, &of, Role::Preimage).await.unwrap();
    assert!(latest.accepted_at_ms > with_preimage.accepted_at_ms);
    assert_eq!(carried(&with_preimage)["body"]["preimage"], json!(preimage));
    assert_eq!(answers(&wallet).await, 2);

    // Once the owner has written it into the record it empties the slot, and releasing the
    // commit consumes its later answers.
    wallet
        .protocol_commit("swap", &[take(&of, Role::Preimage)])
        .await
        .unwrap();
    assert!(slot(&wallet, &of, Role::Preimage).await.is_none());
    // A taken slot stays filled: a later status carrying the preimage doesn't refill it.
    let mut again = status("delivered", "invoice_paid");
    again["preimage"] = json!(preimage);
    answer(&w, &mut desk, 1_000, Kind::Status, of, again).await;
    wallet.receive_and_look_up(None).await.unwrap();
    assert!(slot(&wallet, &of, Role::Preimage).await.is_none());
    wallet.protocol_commit("swap", &release(&of)).await.unwrap();
    assert!(wallet
        .protocol_scan("swap", &answer_prefix(&of))
        .await
        .unwrap()
        .is_empty());
    let after = answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("delivered", "invoice_paid"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();
    assert_eq!(answers(&wallet).await, 0);
    assert!(!pair_kept(&w, &mut wallet, &after).await);
}

#[tokio::test]
async fn test_flow_owner_keeps_no_preimage_for_a_reverse_commit() {
    let w = World::new();
    let provider = w.provider.identity().public();
    let held = Held::commit(
        &serde_json::from_value::<Commit>(commit()).unwrap(),
        &provider,
    );
    assert_eq!(held.payment_hash, None);
    let of = [5; 32];
    let (mut wallet, mut desk) = holding(&w, of, &held).await;
    let mut with = status("delivered", "invoice_paid");
    with["preimage"] = json!("11".repeat(32));
    answer(&w, &mut desk, 1_000, Kind::Status, of, with).await;
    wallet.receive_and_look_up(None).await.unwrap();
    assert!(slot(&wallet, &of, Role::Status).await.is_some());
    assert!(slot(&wallet, &of, Role::Preimage).await.is_none());
}

#[tokio::test]
async fn test_flow_owner_keeps_the_latest_status_by_time_then_feed_order() {
    let w = World::new();
    let provider = w.provider.identity().public();
    let held = Held::commit(
        &serde_json::from_value::<Commit>(commit()).unwrap(),
        &provider,
    );
    let of = [4; 32];
    let (mut wallet, mut desk) = holding(&w, of, &held).await;
    let first = answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("pending", "created"),
    )
    .await;
    // Accepted at the same time: the one later in the feed is the newer status.
    let same = answer(
        &w,
        &mut desk,
        0,
        Kind::Status,
        of,
        status("in_transit", "lockup_pending"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();
    let kept = slot(&wallet, &of, Role::Status).await.unwrap();
    assert_eq!(carried(&kept)["body"]["state"], json!("in_transit"));
    assert_eq!(answers(&wallet).await, 1);

    // Each answered something held: its pair stays, so a re-sent copy can't replace it.
    for msg_id in [first, same] {
        assert!(pair_kept(&w, &mut wallet, &msg_id).await);
    }
}

#[tokio::test]
async fn test_flow_owner_keeps_a_newer_status_over_an_older_one_tried_again() {
    let w = World::new();
    let provider = w.provider.identity().public();
    let held = Held::commit(
        &serde_json::from_value::<Commit>(commit()).unwrap(),
        &provider,
    );
    let of = [12; 32];
    let (mut wallet, mut desk) = holding(&w, of, &held).await;
    // The older status waits as a stored entry while the held entry doesn't read.
    wallet
        .protocol_commit(
            "swap",
            &[LocalWrite::Put {
                key: held_key(&of),
                value: b"{".to_vec(),
            }],
        )
        .await
        .unwrap();
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("pending", "created"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();
    wallet
        .protocol_commit("swap", &[hold(&of, &held).unwrap()])
        .await
        .unwrap();
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("in_transit", "lockup_pending"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();
    wallet.receive_and_look_up(None).await.unwrap();
    // Whichever is tried first, the newer status is the one kept.
    let kept = slot(&wallet, &of, Role::Status).await.unwrap();
    assert_eq!(carried(&kept)["body"]["state"], json!("in_transit"));
}

#[tokio::test]
async fn test_flow_owner_keeps_a_contract_carried_in_a_status() {
    let w = World::new();
    let provider = w.provider.identity().public();
    let held = Held::commit(
        &serde_json::from_value::<Commit>(commit()).unwrap(),
        &provider,
    );
    let of = [1; 32];
    let (mut wallet, mut desk) = holding(&w, of, &held).await;
    // A carried message that isn't this commit's contract from its provider to its owner
    // doesn't take the slot: one answering another commit, one of another kind, one from
    // another sender, one to another recipient.
    let owner = w.owner.identity().public();
    let provider = w.provider.identity().public();
    for carried in [
        kept_message(&w, Kind::Contract, vec![[2; 32]], contract()),
        kept_from(
            &w.provider,
            "desk",
            owner,
            Kind::Status,
            vec![of],
            status("in_transit", "lockup_pending"),
        ),
        kept_from(
            &w.owner,
            "wallet",
            owner,
            Kind::Contract,
            vec![of],
            contract(),
        ),
        kept_from(
            &w.provider,
            "desk",
            provider,
            Kind::Contract,
            vec![of],
            contract(),
        ),
    ] {
        let mut other = status("in_transit", "lockup_pending");
        other["contract"] = carried;
        answer(&w, &mut desk, 1_000, Kind::Status, of, other).await;
    }
    let mut with = status("in_transit", "lockup_pending");
    with["contract"] = kept_message(&w, Kind::Contract, vec![of], contract());
    answer(&w, &mut desk, 1_000, Kind::Status, of, with).await;
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("in_transit", "lockup_confirmed"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();
    // The later status replaced the first in the status slot; the contract stays.
    let latest = slot(&wallet, &of, Role::Status).await.unwrap();
    assert_eq!(
        carried(&latest)["body"]["detail"],
        json!("lockup_confirmed")
    );
    let contract = slot(&wallet, &of, Role::Contract).await.unwrap();
    let nested: Value = {
        use base64::Engine;
        let msg = carried(&contract)["body"]["contract"]["msg"].clone();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(msg.as_str().unwrap())
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(nested["refs"][0], json!(b64(&of)));
    assert_eq!(nested["kind"], json!("swap.contract"));
    assert_eq!(nested["from"]["identity"], json!(pubky_id(&provider)));
    assert_eq!(nested["to"], json!(pubky_id(&owner)));
}

#[tokio::test]
async fn test_flow_owner_retries_an_answer_while_its_held_entry_is_corrupt() {
    let w = World::new();
    let provider = w.provider.identity().public();
    let of = [11; 32];
    let (mut wallet, mut desk) = holding(&w, of, &Held::status_request(&provider)).await;
    wallet
        .protocol_commit(
            "swap",
            &[LocalWrite::Put {
                key: held_key(&of),
                value: b"{\"kind\":\"later\"}".to_vec(),
            }],
        )
        .await
        .unwrap();
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("pending", "created"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();
    assert_eq!(answers(&wallet).await, 0);
    // Once the entry reads again, the kept answer is tried again and taken.
    wallet
        .protocol_commit(
            "swap",
            &[hold(&of, &Held::status_request(&provider)).unwrap()],
        )
        .await
        .unwrap();
    wallet.receive_and_look_up(None).await.unwrap();
    assert_eq!(
        slot(&wallet, &of, Role::Answer).await.unwrap().kind,
        "swap.status"
    );
}

#[tokio::test]
async fn test_flow_second_device_holds_a_commit_from_the_swap_record() {
    let preimage = "11".repeat(32);
    let payment_hash = sha256_hex(&[0x11; 32]);
    let w = World::new();
    let provider = w.provider.identity().public();
    let mut wallet = w.owner_app().await;
    let mut phone = w
        .join(&w.owner, "phone", "swap", &permissions_for(&["swap"]))
        .await
        .unwrap();
    let mut desk = w.provider_app().await;
    wallet.invite(&provider).await.unwrap();

    // The wallet records the swap with its commit; the phone has not read it yet.
    let kept_commit = kept_message(
        &w,
        Kind::Commit,
        vec![],
        serde_json::to_value(submarine_commit(&payment_hash)).unwrap(),
    );
    let commit_hash = {
        use base64::Engine;
        hash(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(kept_commit["msg"].as_str().unwrap())
                .unwrap(),
        )
    };
    // A `detail` this version doesn't know doesn't stop the hold.
    let record = json!({"v": 1, "provider": pubky_id(&provider), "dir": "submarine", "quote_id": QID,
        "quote": "ZnJhbWU", "quote_checked_at": "2026-01-01T00:00:00.000Z",
        "owner_ref": "bitkit-swap-v4:test", "commit": kept_commit,
        "state": "in_transit", "detail": "later_detail", "state_at": "2026-01-01T00:00:00.000Z"});
    let target = RecordTarget {
        collection: collection::collection(),
        natural_key: collection::natural_key(&provider, &uuid_bytes(QID).unwrap()),
    };
    wallet
        .put_record(&target, record.to_string().as_bytes(), vec![])
        .await
        .unwrap();

    // The provider answers the commit; the phone reads the record and the answer together.
    let mut delivered = status("delivered", "invoice_paid");
    delivered["preimage"] = json!(preimage);
    answer(&w, &mut desk, 1_000, Kind::Status, commit_hash, delivered).await;
    phone.receive_and_look_up(None).await.unwrap();
    assert!(slot(&phone, &commit_hash, Role::Status).await.is_some());
    assert!(slot(&phone, &commit_hash, Role::Preimage).await.is_some());
    // The contract is the wallet's to record: the phone keeps none.
    let held: Held = serde_json::from_slice(
        &phone
            .protocol_get("swap", &held_key(&commit_hash))
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(held.other_app);
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Contract,
        commit_hash,
        contract(),
    )
    .await;
    let mut carrying = status("in_transit", "lockup_pending");
    carrying["contract"] = kept_message(&w, Kind::Contract, vec![commit_hash], contract());
    answer(&w, &mut desk, 1_000, Kind::Status, commit_hash, carrying).await;
    phone.receive_and_look_up(None).await.unwrap();
    assert!(slot(&phone, &commit_hash, Role::Contract).await.is_none());

    // Once the record is final, a device that hasn't held the commit holds nothing for it.
    let mut tablet = w
        .join(&w.owner, "tablet", "swap", &permissions_for(&["swap"]))
        .await
        .unwrap();
    let mut finished = record.clone();
    finished["final_at"] = json!("2026-01-01T01:00:00.000Z");
    wallet
        .put_record(&target, finished.to_string().as_bytes(), vec![])
        .await
        .unwrap();
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        commit_hash,
        status("delivered", "invoice_paid"),
    )
    .await;
    tablet.receive_and_look_up(None).await.unwrap();
    assert!(tablet
        .protocol_get("swap", &held_key(&commit_hash))
        .await
        .unwrap()
        .is_none());
    assert_eq!(answers(&tablet).await, 0);
}

#[tokio::test]
async fn test_flow_owner_keeps_the_latest_refusal_until_one_shows_no_swap() {
    let w = World::new();
    let provider = w.provider.identity().public();
    let held = Held::commit(
        &serde_json::from_value::<Commit>(commit()).unwrap(),
        &provider,
    );
    let of = [3; 32];
    let (mut wallet, mut desk) = holding(&w, of, &held).await;
    // The latest one, until one shows the commit made no swap: that one stays for the record.
    for (code, reason, kept) in [
        ("internal_error", "first", "first"),
        ("internal_error", "second", "second"),
        ("busy", "third", "third"),
        ("internal_error", "fourth", "third"),
        ("rate_limited", "fifth", "third"),
    ] {
        let body = json!({"code": code, "reason": reason});
        answer(&w, &mut desk, 1_000, Kind::Refusal, of, body).await;
        wallet.receive_and_look_up(None).await.unwrap();
        let slot = slot(&wallet, &of, Role::Refusal).await.unwrap();
        assert_eq!(carried(&slot)["body"]["reason"], json!(kept));
        assert_eq!(answers(&wallet).await, 1);
    }
}

#[tokio::test]
async fn test_flow_restore_marks_its_commits_until_they_are_withdrawn() {
    let w = World::new();
    let mut wallet = w.owner_app().await;
    let id = wallet.app_id();
    assert_eq!(
        wallet.protocol_get("swap", RESTORED_KEY).await.unwrap(),
        None
    );
    let of = [3; 32];
    let held = Held::status_request(&w.provider.identity().public());
    wallet
        .protocol_commit("swap", &[hold(&of, &held).unwrap()])
        .await
        .unwrap();
    let backup = wallet.backup_layered().await.unwrap();
    drop(wallet);

    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let env = || {
        let transport = Arc::clone(&w.router) as Arc<dyn Transport>;
        w.owner.env_with(Arc::clone(&store), transport)
    };
    let swap = || Arc::new(SwapProtocol::owner(|_| Vec::new()));
    let restored = App::restore(env(), swap(), AppConfig::default(), &backup)
        .await
        .unwrap();
    // Stopped right after the restore committed: the load still sees it, beside the layer.
    drop(restored);
    let mut app = App::load(env(), swap(), AppConfig::default(), id)
        .await
        .unwrap();
    assert!(app
        .protocol_get("swap", RESTORED_KEY)
        .await
        .unwrap()
        .is_some());
    assert!(app
        .protocol_get("swap", &held_key(&of))
        .await
        .unwrap()
        .is_some());
    app.protocol_commit("swap", &[end_restore()]).await.unwrap();
    drop(app);
    let app = App::load(env(), swap(), AppConfig::default(), id)
        .await
        .unwrap();
    assert_eq!(app.protocol_get("swap", RESTORED_KEY).await.unwrap(), None);
}

#[tokio::test]
async fn test_flow_owner_consumes_an_answer_from_another_provider() {
    let w = World::new();
    // Held as sent to some other provider: this provider's answer is consumed.
    let of = [2; 32];
    let (mut wallet, mut desk) = holding(&w, of, &Held::status_request(&[9; 32])).await;
    let msg_id = answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("pending", "created"),
    )
    .await;
    wallet.receive_and_look_up(None).await.unwrap();
    assert_eq!(answers(&wallet).await, 0);
    assert!(!pair_kept(&w, &mut wallet, &msg_id).await);
}

#[tokio::test]
async fn test_flow_owner_keeps_a_status_request_first_answer() {
    let of = [8; 32];
    let w = World::new();
    let provider = w.provider.identity().public();
    let (mut wallet, mut desk) = holding(&w, of, &Held::status_request(&provider)).await;
    // A held status request takes only its first answer.
    answer(
        &w,
        &mut desk,
        1_000,
        Kind::Refusal,
        of,
        json!({"code": "not_found", "reason": "no swap"}),
    )
    .await;
    let second = answer(
        &w,
        &mut desk,
        1_000,
        Kind::Status,
        of,
        status("pending", "created"),
    )
    .await;
    // A list answers no status request: it is consumed, with no pair.
    let list = answer(&w, &mut desk, 1_000, Kind::List, of, json!({"swaps": []})).await;
    wallet.receive_and_look_up(None).await.unwrap();
    let first = slot(&wallet, &of, Role::Answer).await.unwrap();
    assert_eq!(first.kind, "swap.refusal");
    assert_eq!(answers(&wallet).await, 1);
    assert!(pair_kept(&w, &mut wallet, &second).await);
    assert!(!pair_kept(&w, &mut wallet, &list).await);
}

#[tokio::test]
async fn test_flow_owner_keeps_a_list_page_for_its_list_request() {
    let of = [6; 32];
    let w = World::new();
    let provider = w.provider.identity().public();
    let (mut wallet, mut desk) = holding(&w, of, &Held::list_request(&provider)).await;
    answer(&w, &mut desk, 1_000, Kind::List, of, json!({"swaps": []})).await;
    // A contract answers no list request: it is consumed.
    answer(&w, &mut desk, 1_000, Kind::Contract, of, contract()).await;
    wallet.receive_and_look_up(None).await.unwrap();
    assert_eq!(
        slot(&wallet, &of, Role::Answer).await.unwrap().kind,
        "swap.list"
    );
    assert_eq!(answers(&wallet).await, 1);
}

mod frames {
    use pubky_dispatch_core::message::{Message, Sender};
    use swap_protocol::frame::{
        check_frame, sign_frame, FrameError, Reader, RefusedStep, MAX_FRAME,
    };

    use super::*;

    fn rfq() -> Value {
        json!({"dir": "reverse", "from": "btc-lightning-bolt11", "to": "btc-regtest-p2wpkh",
            "amount_sat": "20000", "respond_by": START_MS / 1000 + 60})
    }

    /// A frame from the app `name` of `from` to `to`.
    fn frame(
        from: &TestSigner,
        app: &App,
        name: &str,
        to: [u8; 32],
        kind: Kind,
        refs: Vec<[u8; 32]>,
        b: Value,
    ) -> (Vec<u8>, [u8; 32]) {
        let keys = from.identity().app_keys(name);
        let sender = Sender::of_app(from.identity().public(), &keys);
        let json = Message::new(kind.as_str(), sender, to, START_MS, refs, body(b))
            .unwrap()
            .to_json()
            .unwrap();
        (
            sign_frame(&keys, app.cert(), &to, &json, None).unwrap(),
            hash(&json),
        )
    }

    fn listed(_: &Message, _: &pubky_dispatch_core::records::AppCert) -> Result<(), String> {
        Ok(())
    }

    #[tokio::test]
    async fn test_frame_rfq_and_quote_check_on_both_sides() {
        let w = World::new();
        let wallet = w.owner_app().await;
        let desk = w.provider_app().await;
        let (owner, provider) = (w.owner.identity().public(), w.provider.identity().public());

        let (bytes, rfq_hash) = frame(
            &w.owner,
            &wallet,
            "wallet",
            provider,
            Kind::Rfq,
            vec![],
            rfq(),
        );
        let checked = check_frame(&bytes, &provider, Reader::Provider, START_MS, listed).unwrap();
        assert_eq!(checked.kind, Kind::Rfq);
        assert_eq!(checked.hash(), rfq_hash);

        let (bytes, _) = frame(
            &w.provider,
            &desk,
            "desk",
            owner,
            Kind::Quote,
            vec![rfq_hash],
            quote(),
        );
        let reader = Reader::Owner {
            provider,
            rfq: rfq_hash,
        };
        assert_eq!(
            check_frame(&bytes, &owner, reader, START_MS, listed)
                .unwrap()
                .kind,
            Kind::Quote
        );
        // An answer to another RFQ fails.
        let other = Reader::Owner {
            provider,
            rfq: [3; 32],
        };
        assert!(matches!(
            check_frame(&bytes, &owner, other, START_MS, listed),
            Err(FrameError::Unauthenticated(_))
        ));
    }

    #[tokio::test]
    async fn test_frame_for_another_reader_fails_its_signature() {
        let w = World::new();
        let wallet = w.owner_app().await;
        let provider = w.provider.identity().public();
        let (bytes, _) = frame(
            &w.owner,
            &wallet,
            "wallet",
            provider,
            Kind::Rfq,
            vec![],
            rfq(),
        );
        let elsewhere = [5; 32];
        assert!(matches!(
            check_frame(&bytes, &elsewhere, Reader::Provider, START_MS, listed),
            Err(FrameError::Unauthenticated(_))
        ));
    }

    #[tokio::test]
    async fn test_frame_tampered_message_fails() {
        let w = World::new();
        let wallet = w.owner_app().await;
        let provider = w.provider.identity().public();
        let (bytes, _) = frame(
            &w.owner,
            &wallet,
            "wallet",
            provider,
            Kind::Rfq,
            vec![],
            rfq(),
        );
        let mut doc: Value = serde_json::from_slice(&bytes).unwrap();
        let other = Message::new(
            "swap.rfq",
            Sender::of_app(
                w.owner.identity().public(),
                &w.owner.identity().app_keys("wallet"),
            ),
            provider,
            START_MS,
            vec![],
            body(rfq()),
        )
        .unwrap()
        .to_json()
        .unwrap();
        doc["message"] = json!(pubky_dispatch_core::enc::b64(&other));
        let tampered = serde_json::to_vec(&doc).unwrap();
        assert!(matches!(
            check_frame(&tampered, &provider, Reader::Provider, START_MS, listed),
            Err(FrameError::Unauthenticated(_))
        ));
    }

    #[tokio::test]
    async fn test_frame_size_expiry_and_kind_fail_before_standing() {
        let w = World::new();
        let wallet = w.owner_app().await;
        let provider = w.provider.identity().public();
        let (bytes, _) = frame(
            &w.owner,
            &wallet,
            "wallet",
            provider,
            Kind::Rfq,
            vec![],
            rfq(),
        );
        let big = vec![b' '; MAX_FRAME + 1];
        assert!(matches!(
            check_frame(&big, &provider, Reader::Provider, START_MS, listed),
            Err(FrameError::Unauthenticated(_))
        ));
        let later = wallet.cert().body().expires_at;
        assert!(matches!(
            check_frame(&bytes, &provider, Reader::Provider, later, listed),
            Err(FrameError::Unauthenticated(_))
        ));
        // An RFQ isn't what an owner reads.
        let reader = Reader::Owner {
            provider,
            rfq: [0; 32],
        };
        assert!(matches!(
            check_frame(&bytes, &provider, reader, START_MS, listed),
            Err(FrameError::Unauthenticated(_))
        ));
    }

    #[tokio::test]
    async fn test_frame_standing_and_body_are_refusals() {
        let w = World::new();
        let wallet = w.owner_app().await;
        let provider = w.provider.identity().public();
        let (bytes, rfq_hash) = frame(
            &w.owner,
            &wallet,
            "wallet",
            provider,
            Kind::Rfq,
            vec![],
            rfq(),
        );
        let unlisted =
            |_: &Message, _: &pubky_dispatch_core::records::AppCert| Err("not listed".to_owned());
        let Err(FrameError::Refused(refused)) =
            check_frame(&bytes, &provider, Reader::Provider, START_MS, unlisted)
        else {
            panic!("an unlisted certificate is refused");
        };
        assert_eq!(refused.step, RefusedStep::Standing);
        assert_eq!(refused.frame.hash(), rfq_hash);
        assert_eq!(
            refused.frame.message().from.identity,
            w.owner.identity().public()
        );
        let mut wrong = rfq();
        wrong["dir"] = json!("submarine");
        let (bytes, _) = frame(
            &w.owner,
            &wallet,
            "wallet",
            provider,
            Kind::Rfq,
            vec![],
            wrong,
        );
        assert!(matches!(
            check_frame(&bytes, &provider, Reader::Provider, START_MS, listed),
            Err(FrameError::Refused(r)) if r.step == RefusedStep::Body
        ));
    }

    #[tokio::test]
    async fn test_frame_rfq_from_a_provider_app_is_refused_its_scope() {
        let w = World::new();
        let desk = w.provider_app().await;
        let owner = w.owner.identity().public();
        let (bytes, _) = frame(&w.provider, &desk, "desk", owner, Kind::Rfq, vec![], rfq());
        assert!(matches!(
            check_frame(&bytes, &owner, Reader::Provider, START_MS, listed),
            Err(FrameError::Refused(r)) if r.step == RefusedStep::Scope
        ));
    }

    #[tokio::test]
    async fn test_frame_needs_only_the_sending_scope_of_its_certificate() {
        // A scope under swap's root this version doesn't know, and no `reply.add`: step 7 asks
        // only for `swap`.
        let w = World::new();
        let (owner, provider) = (w.owner.identity().public(), w.provider.identity().public());
        let keys = w.owner.identity().app_keys("partial");
        let spec = AppSpec::new(&["swap", "swap_later"])
            .with_permissions(&[Permission::ClaimsRead, Permission::ClaimsWrite]);
        let cert = pubky_dispatch_client::testing::issue_cert(
            w.owner.identity().key(),
            &keys,
            &spec,
            START_MS,
        )
        .unwrap();
        let json = Message::new(
            Kind::Rfq.as_str(),
            Sender::of_app(owner, &keys),
            provider,
            START_MS,
            vec![],
            body(rfq()),
        )
        .unwrap()
        .to_json()
        .unwrap();
        let bytes = sign_frame(&keys, &cert, &provider, &json, None).unwrap();
        let checked = check_frame(&bytes, &provider, Reader::Provider, START_MS, listed);
        assert!(checked.is_ok());
    }

    #[tokio::test]
    async fn test_frame_invite_travels_outside_the_signature() {
        let w = World::new();
        let desk = w.provider_app().await;
        let (owner, provider) = (w.owner.identity().public(), w.provider.identity().public());
        let keys = w.provider.identity().app_keys("desk");
        let json = Message::new(
            "swap.quote",
            Sender::of_app(provider, &keys),
            owner,
            START_MS,
            vec![[1; 32]],
            body(quote()),
        )
        .unwrap()
        .to_json()
        .unwrap();
        let with = sign_frame(&keys, desk.cert(), &owner, &json, Some("code".into())).unwrap();
        let reader = Reader::Owner {
            provider,
            rfq: [1; 32],
        };
        assert_eq!(
            check_frame(&with, &owner, reader, START_MS, listed)
                .unwrap()
                .invite
                .as_deref(),
            Some("code")
        );
        // Dropping the code once used leaves a frame that still verifies.
        let mut doc: Value = serde_json::from_slice(&with).unwrap();
        doc.as_object_mut().unwrap().remove("invite");
        let without = serde_json::to_vec(&doc).unwrap();
        assert!(check_frame(&without, &owner, reader, START_MS, listed)
            .unwrap()
            .invite
            .is_none());
    }
}

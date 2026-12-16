//! An owner and a provider, each on its own Dispatch, run first contact, a commit and a
//! contract over the Dispatch (swap spec Sections 4 and 5), on the client's in-process test
//! Dispatch.

// Fixed test state, where a failure is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use pubky_dispatch_client::app::{App, AppConfig, Delivery, OutgoingMessage, MAX_CURSOR_DEFER_MS};
use pubky_dispatch_client::clock::TestClock;
use pubky_dispatch_client::store::{MemoryStore, StateStore};
use pubky_dispatch_client::testing::{
    AppSpec, ProtocolSpec, Router, Seeds, TestHomeserver, TestIdentity, TestSigner, START_MS,
};
use pubky_dispatch_client::transport::Transport;
use pubky_dispatch_core::enc::hash;
use pubky_dispatch_core::scopes::Permission;
use serde_json::{json, Map, Value};
use swap_protocol::client::{Received, INBOX_PREFIX};
use swap_protocol::kinds::{check_contract, ChainKind, Chained, Commit, Contract, Kind, Quote};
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
        App::join(env, Arc::new(SwapProtocol), config, request)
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
    let (delivery, commit_hash) = send(&mut wallet, message).await;
    assert!(
        matches!(delivery, Delivery::Accepted { .. }),
        "{delivery:?}"
    );

    // The provider's receive step keeps it, with what it needs to verify it later.
    desk.receive(None).await.unwrap();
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
    wallet.receive(None).await.unwrap();
    let got = inbox(&wallet).await;
    assert_eq!(got.len(), 1);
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

    // A contract that answers some other commit fails them, though its fields fit.
    let mut message = OutgoingMessage::new(owner, Kind::Contract.as_str(), body(contract()));
    message.refs = vec![[9; 32]];
    send(&mut desk, message).await;
    wallet.receive(None).await.unwrap();
    let got = inbox(&wallet).await;
    assert_eq!(got.len(), 2);
    let other: Chained<Contract> = chained(&got[1]);
    assert!(check_contract(&other, &kept_commit, &q).is_err());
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
    desk.receive(None).await.unwrap();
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
    desk.receive(None).await.unwrap();
    assert!(inbox(&desk).await.is_empty());
    // Dropped, not held for a retry: the cursor moved past it.
    assert!(desk.cursor() > before);
}

#[tokio::test]
async fn test_flow_app_with_extra_permissions_cannot_join() {
    let w = World::new();
    let joined = w.join(&w.owner, "wallet", "swap", &Permission::ALL).await;
    let error = joined.err().unwrap_or_default();
    assert!(error.contains("swap spec Section 2"), "{error}");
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
    async fn test_frame_from_a_certificate_lacking_a_permission_is_refused_its_scope() {
        // `swap` beside another protocol's scope, without `reply.add`: the frame
        // authenticates, and step 7 refuses it for the certificate's permissions.
        let w = World::new();
        let (owner, provider) = (w.owner.identity().public(), w.provider.identity().public());
        let keys = w.owner.identity().app_keys("partial");
        let spec = AppSpec::new(&["swap", "other"])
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
        assert!(matches!(
            check_frame(&bytes, &provider, Reader::Provider, START_MS, listed),
            Err(FrameError::Refused(r)) if r.step == RefusedStep::Scope
        ));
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

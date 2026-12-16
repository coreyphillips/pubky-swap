//! The protocol as a Dispatch client runs it: the checks every received message passes, the
//! kinds an app accepts, the `swap.swaps` collection, and the receive step.
//!
//! The receive step keeps each verified message, as swap spec Section 6 keeps messages, in
//! the protocol's local store under [`INBOX_PREFIX`], keyed by its position in the inbox, and
//! moves the cursor in the same batch. Within one generation a scan returns messages in feed
//! order; across generations a reader orders them with the Dispatch client's
//! `App::received_order` on the `generation` and `seq` each entry keeps (Dispatch spec 8.3). Acting on it (an owner recording a contract under its fence and
//! funding, a provider building a contract) belongs to the owner and provider logic that
//! reads those entries; this crate gives them the rules, in [`crate::kinds`] and
//! [`crate::record`].

use pubky_dispatch_client::app::{
    Collection, Effect, LocalWrite, MissedEntries, Outcome, Protocol, ReceiveContext,
    ReceivedMessage, RecordExpiry, ResendNeeded, StoreFailure,
};
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::message::Message;
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::time::rfc3339;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::collection;
use crate::kinds::{self, Kind};
use crate::record::KeptMessage;
use crate::scopes::{is_own_root, permissions_for, SwapScope, PROTOCOL};

/// The local key prefix of received messages: `inbox/<generation>/<seq>`, each 20 digits, the
/// entry's position in the inbox. A retry of the same entry reports the same position, so it
/// writes the same key. Keys sort in feed order within a generation only: a move or a key
/// change continues the sequence under the next generation, so a reader orders entries of
/// different generations with `App::received_order` (Dispatch spec 8.3).
pub const INBOX_PREFIX: &[u8] = b"inbox/";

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
}

/// Check a certificate's permissions against its swap scopes (swap spec Section 2): it holds
/// at least what each swap scope it carries needs, and, when every scope it carries is a
/// swap scope, exactly their union.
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
    let all_swap = !scopes.is_empty() && scopes.iter().all(|s| SwapScope::parse(s).is_some());
    if all_swap && cert.permissions() != needed.as_slice() {
        return Err(
            "swap spec Section 2: the certificate's permissions are not its swap scopes' union"
                .into(),
        );
    }
    Ok(())
}

/// The `swap` protocol as a Dispatch client runs it, to register in the app's protocol set.
#[derive(Clone, Copy, Debug, Default)]
pub struct SwapProtocol;

impl Protocol for SwapProtocol {
    fn name(&self) -> String {
        PROTOCOL.to_owned()
    }

    /// The app's own certificate passes the permission rule of swap spec Section 2.
    fn check_own_certificate(&self, cert: &AppCert) -> Result<(), String> {
        check_certificate(cert)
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
    /// that sends it and received under the one that receives it, with both certificates
    /// holding the permissions their swap scopes need (swap spec Section 2, 5).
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
        check_certificate(sender)?;
        check_certificate(own)?;
        if !sender.holds_scope(kind.sender().name()) || !own.holds_scope(kind.recipient().name()) {
            return Err("swap spec Section 2: a kind these scopes don't send or receive".into());
        }
        Ok(())
    }

    /// The Dispatch kinds the certificate's scopes receive (swap spec Section 2).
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
        };
        let Ok(value) = serde_json::to_vec(&received) else {
            return Outcome::Drop {
                reason: "swap spec Section 6: the message can't be kept".into(),
            };
        };
        let key = [
            INBOX_PREFIX,
            format!("{:020}/{:020}", message.generation, message.seq).as_bytes(),
        ]
        .concat();
        match cx.local(LocalWrite::Put { key, value }) {
            Ok(()) => Outcome::Apply(Effect::default()),
            Err(error) => match StoreFailure::try_from(error) {
                Ok(failure) => Outcome::Retry(failure),
                Err(_) => Outcome::Drop {
                    reason: "swap spec Section 6: the message can't be kept".into(),
                },
            },
        }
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

    /// `swap.swaps` (swap spec Section 6).
    fn collections(&self) -> Vec<Collection> {
        vec![collection::collection()]
    }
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
        let extra = cert("w", &["swap"], &Permission::ALL);
        assert!(check_certificate(&extra).is_err());
        let undefined = cert("w", &["swap", "swap_x"], &permissions_for(&["swap"]));
        assert!(check_certificate(&undefined).is_err());
    }

    #[test]
    fn test_client_kinds_go_only_between_their_scopes() {
        let protocol = SwapProtocol;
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
        // The exact-union rule doesn't apply beside another protocol's scope, so the
        // permission rule alone refuses a certificate without `reply.add`.
        let partial = cert(
            "w",
            &["swap", "other"],
            &[Permission::ClaimsRead, Permission::ClaimsWrite],
        );
        assert!(check_certificate(&partial).is_err());
        let full = cert("w", &["swap", "other"], &permissions_for(&["swap"]));
        assert_eq!(check_certificate(&full), Ok(()));
        let protocol = SwapProtocol;
        let commit = message(Kind::Commit);
        let desk = app("swap_provide");
        assert_eq!(protocol.check_scopes(&commit, &full, &desk), Ok(()));
        assert!(protocol.check_scopes(&commit, &partial, &desk).is_err());
        assert!(protocol
            .check_scopes(&message(Kind::Contract), &desk, &partial)
            .is_err());
    }

    #[test]
    fn test_client_member_for_needs_swap_provide() {
        let member = Map::from_iter([("endpoint".to_owned(), Value::from("https://desk"))]);
        let ask = RecordExpiry::Never;
        let (kept, _) = SwapProtocol.member_for(Some(&member), ask, &app("swap_provide"));
        assert_eq!(kept, Some(member.clone()));
        let (dropped, _) = SwapProtocol.member_for(Some(&member), ask, &app("swap"));
        assert_eq!(dropped, None);
    }
}

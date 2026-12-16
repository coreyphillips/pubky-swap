//! The frame that carries `swap.rfq`, `swap.quote` and `swap.refusal` on the provider's quote
//! endpoint, outside the Dispatch (swap spec Section 4.1), and its checks (Section 4.2).

use pubky_dispatch_core::enc::{b64, hash, unb64, unb64_array};
use pubky_dispatch_core::json::parse_json;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::message::Message;
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::sig::{self, SignedDoc};
use serde::{Deserialize, Serialize};

use crate::client::check_certificate;
use crate::kinds::{self, Kind};

/// The signature label of a frame (swap spec Section 4.1).
pub const FRAME_LABEL: &str = "swap/v1/frame";

/// The `kind` of a frame.
pub const FRAME_KIND: &str = "swap.frame";

/// The most bytes a frame takes, checked before it is parsed (swap spec Section 4.2 step 0).
pub const MAX_FRAME: usize = 12_288;

/// A frame as it travels (swap spec Section 4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameDoc {
    /// 1.
    pub v: u32,
    /// `swap.frame`.
    pub kind: String,
    /// The message JSON bytes, base64url.
    pub message: String,
    /// The sender app's signature, base64url.
    pub sig: String,
    /// The sender app's certificate (Dispatch wire 2.2).
    pub cert: SignedDoc,
    /// An invite code, on a first-contact `swap.quote` only; outside the signed message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
}

/// Sign `message_json`, a message's exact JSON bytes, into a frame for `recipient`: the
/// sender app's key over `lp("swap/v1/frame", recipient identity, message JSON bytes)`.
///
/// # Errors
///
/// Text naming the rule, if the frame can't be written.
pub fn sign_frame(
    keys: &AppKeys,
    cert: &AppCert,
    recipient: &[u8; 32],
    message_json: &[u8],
    invite: Option<String>,
) -> Result<Vec<u8>, String> {
    let sig = keys.sign(FRAME_LABEL, &[recipient, message_json]);
    let doc = FrameDoc {
        v: 1,
        kind: FRAME_KIND.into(),
        message: b64(message_json),
        sig: b64(&sig),
        cert: cert.signed().clone(),
        invite,
    };
    serde_json::to_vec(&doc)
        .map_err(|_| "swap spec Section 4.1: the frame can't be written".to_owned())
}

/// Who reads a frame, which sets the kinds it takes (swap spec Section 4.2 step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reader {
    /// A provider, which takes `swap.rfq`.
    Provider,
    /// An owner, which takes `swap.quote` or `swap.refusal` from the provider it asked, in
    /// answer to its RFQ.
    Owner {
        /// The provider asked.
        provider: [u8; 32],
        /// The RFQ's hash.
        rfq: [u8; 32],
    },
}

/// A frame that failed a check (swap spec Section 4.2).
#[derive(Clone, Debug)]
pub enum FrameError {
    /// Steps 0 to 5: the request isn't authenticated. A provider answers an HTTP error
    /// (`400`, `401` or `413`) or closes the stream, and signs nothing about it.
    Unauthenticated(String),
    /// Steps 6 to 8: authenticated, and refused. The provider answers it with a signed
    /// `swap.refusal` to the sender, its `refs[0]` the frame's hash.
    Refused(Box<Refused>),
}

/// The step an authenticated frame failed (swap spec Section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusedStep {
    /// Step 6: the certificate's standing, including a Dispatch copy the reader couldn't
    /// read, which a provider answers `identity_unconfirmed`.
    Standing,
    /// Step 7: the sending scope or the certificate's permissions.
    Scope,
    /// Step 8: the body.
    Body,
}

/// An authenticated frame that was refused, with what answering it needs.
#[derive(Clone, Debug)]
pub struct Refused {
    /// The authenticated frame: its message names the sender, and
    /// [`AuthenticatedFrame::hash`] is the `refs[0]` of the answer.
    pub frame: AuthenticatedFrame,
    /// The step that failed.
    pub step: RefusedStep,
    /// The rule it broke.
    pub rule: String,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Unauthenticated(rule) => f.write_str(rule),
            FrameError::Refused(refused) => f.write_str(&refused.rule),
        }
    }
}

impl std::error::Error for FrameError {}

fn unauth<T>(rule: &str) -> Result<T, FrameError> {
    Err(FrameError::Unauthenticated(format!(
        "swap spec Section 4.2: {rule}"
    )))
}

/// A frame that passed every check.
#[derive(Clone, Debug)]
pub struct CheckedFrame {
    /// The message.
    pub message: Message,
    /// Its kind.
    pub kind: Kind,
    /// Its exact JSON bytes, whose hash names it in `refs`.
    pub message_json: Vec<u8>,
    /// The sender app's certificate.
    pub cert: AppCert,
    /// The invite code, if the frame carried one.
    pub invite: Option<String>,
}

impl CheckedFrame {
    /// The message's hash (Dispatch wire 1.5), as `refs` names it.
    pub fn hash(&self) -> [u8; 32] {
        hash(&self.message_json)
    }
}

/// A frame that passed steps 0 to 5 only (swap spec Section 4.2): authenticated, and not yet
/// checked for standing, scope or body. [`AuthenticatedFrame::admit`] finishes the check.
#[derive(Clone, Debug)]
pub struct AuthenticatedFrame(CheckedFrame);

impl AuthenticatedFrame {
    /// The message.
    pub fn message(&self) -> &Message {
        &self.0.message
    }

    /// The sender app's certificate, verified.
    pub fn cert(&self) -> &AppCert {
        &self.0.cert
    }

    /// The message's kind.
    pub fn kind(&self) -> Kind {
        self.0.kind
    }

    /// The message's hash (Dispatch wire 1.5), as `refs` names it.
    pub fn hash(&self) -> [u8; 32] {
        self.0.hash()
    }
}

/// Check a frame as `reader`, the reader's own identity being `own`, at `now_ms`, stopping at
/// the first failure (swap spec Section 4.2): [`authenticate_frame`], then
/// [`AuthenticatedFrame::admit`] with what `standing` returns for step 6. A reader that reads
/// `identity.json` asynchronously calls the two itself.
///
/// # Errors
///
/// [`FrameError`] naming the step that failed.
pub fn check_frame(
    bytes: &[u8],
    own: &[u8; 32],
    reader: Reader,
    now_ms: u64,
    standing: impl FnOnce(&Message, &AppCert) -> Result<(), String>,
) -> Result<CheckedFrame, FrameError> {
    let frame = authenticate_frame(bytes, own, reader, now_ms)?;
    let standing = standing(frame.message(), frame.cert());
    frame.admit(standing)
}

/// Steps 0 to 5 of a frame's check (swap spec Section 4.2): it is authenticated, from the
/// app its certificate names, to `own`, and of a kind the quote endpoint carries to `reader`.
///
/// # Errors
///
/// [`FrameError::Unauthenticated`] naming the step that failed.
pub fn authenticate_frame(
    bytes: &[u8],
    own: &[u8; 32],
    reader: Reader,
    now_ms: u64,
) -> Result<AuthenticatedFrame, FrameError> {
    // Step 0.
    if bytes.len() > MAX_FRAME {
        return unauth("a frame is over 12,288 bytes");
    }
    // Step 1: the frame and its message are strict JSON; `from` only finds the key.
    let Ok(doc) = parse_json::<FrameDoc>(bytes) else {
        return unauth("the frame isn't strict JSON with a frame's members");
    };
    if doc.v != 1 || doc.kind != FRAME_KIND {
        return unauth("the frame's `v` or `kind`");
    }
    let Ok(message_json) = unb64(&doc.message) else {
        return unauth("`message` isn't base64url");
    };
    let Ok(message) = Message::parse(&message_json, &[]) else {
        return unauth("the message isn't a strict JSON message");
    };
    // Steps 2 and 3: the certificate's size, signature and reader checks, its app, and expiry.
    let Ok(cert) = AppCert::verify(&doc.cert, &message.from.identity) else {
        return unauth("the certificate doesn't verify for the sender");
    };
    if cert.body().app_id != message.from.app_id {
        return unauth("the certificate doesn't name the sender app");
    }
    if cert.body().expires_at <= now_ms {
        return unauth("the certificate has expired");
    }
    // Step 4.
    let Ok(signature) = unb64_array::<64>(&doc.sig) else {
        return unauth("`sig` isn't 64 bytes of base64url");
    };
    if sig::verify(
        &cert.body().signing_key,
        FRAME_LABEL,
        &[own, &message_json],
        &signature,
    )
    .is_err()
    {
        return unauth("the frame's signature doesn't verify");
    }
    // Step 5: addressed to the reader, a kind the endpoint carries this way.
    if message.to != *own {
        return unauth("the message isn't for the reader");
    }
    let kind = Kind::parse(&message.kind);
    let kind = match (reader, kind) {
        (Reader::Provider, Some(Kind::Rfq)) => Kind::Rfq,
        (Reader::Owner { provider, rfq }, Some(k @ (Kind::Quote | Kind::Refusal))) => {
            if message.from.identity != provider || message.refs.first() != Some(&rfq) {
                return unauth("the answer isn't from the provider asked, to its RFQ");
            }
            k
        }
        _ => return unauth("a kind the quote endpoint doesn't carry to this reader"),
    };
    Ok(AuthenticatedFrame(CheckedFrame {
        message,
        kind,
        message_json,
        cert,
        invite: doc.invite,
    }))
}

impl AuthenticatedFrame {
    /// Steps 6 to 8 of an authenticated frame's check (swap spec Section 4.2). `standing` is
    /// step 6's result: the reader read the sender's `identity.json` as Dispatch spec 4.3
    /// says, at most 10 minutes old, and the certificate is listed for the app or is an
    /// earlier certificate of a listed app whose renewal is open. A provider that couldn't
    /// read the owner's Dispatch copy passes an error, and answers `identity_unconfirmed`.
    ///
    /// # Errors
    ///
    /// [`FrameError::Refused`] with the frame and the step that failed.
    pub fn admit(self, standing: Result<(), String>) -> Result<CheckedFrame, FrameError> {
        let refuse = |frame: AuthenticatedFrame, step, rule: String| {
            Err(FrameError::Refused(Box::new(Refused { frame, step, rule })))
        };
        if let Err(rule) = standing {
            return refuse(
                self,
                RefusedStep::Standing,
                format!("swap spec Section 4.2 step 6: {rule}"),
            );
        }
        let checked = &self.0;
        if !checked.cert.holds_scope(checked.kind.sender().name()) {
            let rule = "swap spec Section 4.2: the certificate lacks the sending scope".into();
            return refuse(self, RefusedStep::Scope, rule);
        }
        if let Err(rule) = check_certificate(&checked.cert) {
            return refuse(self, RefusedStep::Scope, rule);
        }
        if let Err(e) = kinds::check_body(
            checked.kind,
            &checked.message.body,
            checked.message_json.len(),
        ) {
            return refuse(self, RefusedStep::Body, e.to_string());
        }
        Ok(self.0)
    }
}

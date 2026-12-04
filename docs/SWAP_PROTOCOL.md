# Swaps on Pubky Dispatch

Status: third draft for discussion on [pubky/paykit-rs#302](https://github.com/pubky/paykit-rs/issues/302), 29 Nov 2026. Nothing here is implemented. This revision takes in ben-kaufman's answers to the second draft ([#302](https://github.com/pubky/paykit-rs/issues/302#issuecomment-7106833037)): a provider's word that a payment failed doesn't let Paykit write `failed`, the name `swap`, HTTPS as the baseline with iroh optional, and the Dispatch's renamed permissions, provider quotas, quote framing and the `swaps` record policy. BitcoinErrorLog backed the direction on #302 ([comment](https://github.com/pubky/paykit-rs/issues/302#issuecomment-7136272498)), and the swap part of the Capabilities design (#229) now points here.

This proposes swaps as their own protocol on Pubky Dispatch, formerly the Pubky Switch (renamed in pubky/pubky-dispatch#447), as ben-kaufman suggested on #302, instead of Paykit extension kinds (`paykit-cap.*`, Paykit Capabilities §13.1). The protocol owns discovery, quotes, commitments, contracts, status, claims, refunds and restore, and its spec lives in this repo. How a swap fulfills a Paykit payment request belongs to the Paykit team, in Paykit's spec; Section 10 lists what that needs from this protocol. It builds on the Dispatch at [`c2b19c9`](https://github.com/pubky/pubky-dispatch/tree/c2b19c95f5f60937df3995efda13e477e9b1ff47), the revision Paykit v0.2 pins, and cites it as "Dispatch §N" (spec) and "Dispatch wire N" (wire format). The rename reached the wire: conversation entries are now reply grants, `conversation.add` is `reply.add`, and `invite_code.put` no longer takes a `context`.

The comparison with the extension approach is on [#302](https://github.com/pubky/paykit-rs/issues/302#issuecomment-6954882363). In short: v0.2 extension kinds may carry no destination and no payment semantics (Paykit v0.2 §3.3), while a commit carries an invoice and a contract carries a hold invoice and lockup terms; and unread extension messages fall under an eviction rule by which one may be lost, which a contract or a status message can't afford.

## Context

What pubky-swap does today, at `main` (`93b9cb0`):

- **Carrier.** iroh `direct/1`: one reply per request the client opens. Two wires share it: the native `SwapMessage` (which bitkit-core#182 speaks, at swap-common `f45e204`) and the §13.1 `paykit-cap.*` kinds (`swap_common::paykit_cap::v1`, [CLIENT_ADAPTERS.md](CLIENT_ADAPTERS.md#the-capabilities-131-wire)).
- **Agreement.** Three chained hashes, `terms_hash`, `commit_hash` and `contract_hash`, over JCS objects. `terms_hash` covers the owner's identity, so a quote signed for one owner doesn't verify for another. The provider signs the quote and the contract. The contract is stored with the swap, and an identical commit gets it back, also after a restart.
- **Status.** Only in reply on `direct/1`, and never with a preimage. Terminal states also go over Homeserver DMs (`notify_terminal_peer`), and a reverse swap's "claimable" hint wakes the owner through a wake grant the owner sent (#117, topic `swap.claimable` on synonymdev/wake). Pushing every state change (#141) has no route to the owner.
- **Discovery.** A signed Capability Descriptor on the provider's Homeserver (`/pub/paykit/ext/capabilities/v1/apps/pubky-swap.json`), signed with the capability signing key that `--paykit-setup` delegates (#126, #129).
- **Restore.** The owner lists its swaps at each provider (`SwapListRequest`, #113) and re-derives each swap's secrets from its `owner_ref`. Only reverse swaps are rebuilt this way: a submarine refund needs the owner's invoice, which the listing doesn't carry.

What the Dispatch gives a protocol (Dispatch §1): scopes and the Dispatch permissions each needs, message kinds, collections of shared records with fixed policies, claims, and signed formats under its own labels. Everything else is the Dispatch's: identities, app certificates and records, sealed and signed messages up to 64 KiB (Dispatch §5.1), admission, the feed, push (Dispatch §9), backups and restore.

## Decisions (proposed)

| | Decision |
| --- | --- |
| S1 | The protocol is named `swap` (agreed on #302). Its kinds are `swap.<name>`, its app record member is `protocols.swap`, and its scope roots `swap` and `swap_provide` belong to it under Dispatch §3.3. It is not specific to Pubky Swaps: any provider that settles by hash, such as an Orchestra or Arkade swap service, can speak it. |
| S2 | Two scopes: `swap` for owners (wallets) and `swap_provide` for providers. |
| S3 | Quotes come from the provider's quote endpoint, named in its signed app record: HTTPS, which every wallet supports, or iroh, which a wallet may support. A wallet compares providers there and uses the Dispatch only with the one the user picks. On first contact the quote carries a one-use invite code to the provider's Dispatch. Every message that creates or changes a swap travels over the Dispatch. |
| S4 | The §13.1 objects carry over unchanged, signed under this protocol's labels: `swap/terms/v1`, `swap/commit/v1`, `swap/contract/v1`. The signed terms already name the owner they are for. |
| S5 | Public prices are optional and indicative. The signed quote sets the terms. |
| S6 | The owner keeps each swap in its own store and in a `swaps` collection on its own Dispatch, keyed by the quote's `quote_id`, both written before the commit is sent. The collection is ordinary, not permanent, and a finished swap's record is deleted after 30 days. The provider keeps its state in its own store, as today. |
| S7 | The provider sends `swap.status` on every state change, with the Dispatch's `notify` flag when the owner has to act. For a submarine swap it carries the preimage once the invoice is paid. This replaces the wake grant and the Homeserver DM. |
| S8 | The Paykit team specifies paying with a swap, in Paykit's spec. The payee sees an ordinary on-chain or Lightning payment and needs nothing swap-specific (Section 10). |
| S9 | Bitkit moves from today's wire straight to this one, skipping the §13.1 wire. Swaps already funded on today's wire finish or refund there (Section 12). |
| S10 | `liquidity/1` (#84) stays a separate protocol for now. When it or another provider type returns, a protocol per type is weighed against one shared protocol for Lightning services, since each protocol is one more set of scopes that signers support and users approve (BitcoinErrorLog, #302). |

## 1. Terms

| Term | Meaning |
| --- | --- |
| **Owner** | The identity whose wallet starts the swap and receives its result. One of its apps holds `swap`. |
| **Provider** | The identity that quotes and funds swaps. Its app holds `swap_provide`. A provider daemon is a separate identity from any wallet. |
| **Reverse swap** | The owner pays Lightning (a hold invoice) and receives on chain: the provider locks coins the owner claims with the preimage. |
| **Submarine swap** | The owner pays on chain (a lockup) and receives Lightning: the provider pays the owner's invoice and claims the lockup with its preimage. |
| **Lockup** | The on-chain HTLC output, P2WSH or Taproot (`lock_profile`), claimable with the preimage or refundable after `timeout_block_height`. |
| **Quote endpoint** | The provider's request/reply endpoint for quotes, named in its app record: HTTPS, or iroh `direct/1` (Section 4). |

## 2. Scopes and Dispatch permissions

| Scope | Held by | Sends | Receives | Dispatch permissions | Shared Data Key |
| --- | --- | --- | --- | --- | --- |
| `swap` | Owner apps | `swap.commit`, `swap.status_request`, `swap.list_request` | `swap.contract`, `swap.status`, `swap.list`, `swap.refusal` | `claims.read`, `claims.write`, `reply.add` | Yes, for the `swaps` collection |
| `swap_provide` | Provider apps | `swap.contract`, `swap.status`, `swap.list`, `swap.refusal` | `swap.commit`, `swap.status_request`, `swap.list_request` | `lists.read`, `lists.manage`, `reply.add` | No |

- **The owner needs `reply.add`.** Before its first write to a provider, it writes a reply grant for the provider to its own Dispatch, so the provider's `swap.contract` and `swap.status` are admitted (Dispatch §7, Reply grants). A wallet that also holds Paykit scopes has the permission anyway, which would hide its absence, so first contact is tested with a wallet that holds `swap` alone.
- **The provider's `reply.add`** registers and withdraws invite codes (`invite_code.put`, `invite_code.delete`, Dispatch §7).
- **`lists.read`** shows the provider whether it already admits an owner, by a reply grant or as a kept peer, so only a quote to an owner it doesn't admit carries an invite (Section 4).
- **`lists.manage`** prunes reply grants, which never expire on their own (Dispatch §7, Pruning). Once a day the provider removes the grant of each owner that isn't a kept peer, whose last admitted append is at least 180 days old, to whom it sent nothing in that time, and with whom it holds no swap that is unfinished or within its 30-day retention. A pruned owner is admitted again with a new invite. A provider that doesn't prune fills `max_reply_peers` (100,000 by default, Dispatch §6.3), and then a commit that needs a new reply grant waits.
- **`claims.*`** lets an owner's apps agree which one drives a swap's claim or refund (Section 6).
- **One certificate.** A wallet holds `swap` next to its Paykit scopes in one certificate under one App ID (Dispatch §3.2, "Several protocols in one certificate"), and the Dispatch client already runs several protocols that way. The wallet's signer issues the `swap` scopes only once it knows this protocol's scope table, since it approves only scopes it knows (Dispatch §3.2, Approval).

## 3. Discovery: the provider's app record

The provider publishes its quote endpoint, and optionally indicative prices, in its app record (Dispatch §4.2): on its Dispatch, and on its Homeserver at `/pub/pubky-dispatch/v1/apps/<app_id>.json`, so a wallet reads it without being admitted. A wallet reads it as any public app record (Dispatch §4.3): the provider's `identity.json` from the Homeserver and from the provider's Dispatch, the higher version of the two, and then the records of the apps it lists. The record is signed by the provider app's signing key, which its certificate ties to the provider identity. This replaces both the Capability Descriptor's own signature and the `paykit-cap/subkey/v1` delegation. A reader trusts a record for at most the provider's record age limit after its `updated_at` (90 days by default, Dispatch §4.3), so the provider signs its record again before then.

```json
"accepts": ["swap.commit", "swap.status_request", "swap.list_request"],
"protocols": { "swap": {
  "v": 1,
  "network": "bitcoin",
  "quote": { "https": "https://swap.example.com/swap/v1/quote" },
  "edges": [ {
    "from": "btc-lightning-bolt11", "to": "btc-bitcoin-p2wpkh",
    "min": "25000", "max": "5000000",
    "lock_profiles": ["taproot_boltz", "p2wsh"],
    "atomicity": "hash",
    "indicative": { "offer_id": "<uuid>", "base": "0", "ppm": "5000", "onchain": "1500" } } ],
  "features": ["swap-list-v1"] } }
```

- **`quote`** names one endpoint or both: `https`, a URL, and `iroh`, the provider's key on `direct/1` (Section 4).
- **Edges** are the descriptor's (CLIENT_ADAPTERS.md, "The swap/1 Capability Descriptor"): exact Payment Endpoint Identifiers, one edge per identifier, and amounts as integer strings. They say what the provider swaps, so a wallet asks only providers that can serve the payment.
- **`indicative`** is optional: a fee formula, `base + floor(a * ppm / 1e6) + onchain`, that lets a wallet rank providers before asking. It binds nothing, so the record changes when the provider's prices change, not with every quote. A provider that prices per request leaves it out. Timeouts, confirmations and funding windows are in the signed quote.

## 4. Quotes and first contact

The Dispatch admits no unsolicited first message in v0.2 (Dispatch §19, decision 1), and its connect requests carry no content and are off by default (Dispatch §7). So the RFQ and quote go to the provider's quote endpoint, outside the Dispatch.

1. **Compare.** The wallet reads the app records of the providers it knows, picks those whose edges fit, and asks each for a quote. It writes nothing to any of them over the Dispatch.
2. **Ask.** `swap.rfq` goes to the quote endpoint in a signed frame (below): over HTTPS as a `POST` to the URL, over iroh as one `direct/1` request. It names the `owner`.
3. **Quote.** The provider answers `swap.quote` in a signed frame. Its terms name the owner (`terms_hash` covers it), so the quote is no use to anyone else. When its lists show neither a reply grant nor a kept peer for that owner, the quote also carries an `invite`: a code registered for this quote, with one use and expiring at the quote's `valid_until` (Dispatch §7, "One per visit"). A quote to an owner the provider already admits carries none.
4. **Commit.** The user picks one quote. The wallet writes its reply grant for the provider (Section 2) and appends `swap.commit` to the provider's inbox, presenting the code in `Dispatch-Invite-Code` if it has one. As it accepts the commit, the Dispatch spends the code's use and, since the owner needed the code, gives the owner a reply grant at the provider (Dispatch §7, Redeeming). From here on the commit, the contract, status requests and updates all go over the Dispatch.

**The frame.** A message on the Dispatch takes its signature from the sealed plaintext and the sender's certificate from the inbox entry (Dispatch §5.2), and the quote endpoint has neither, so it carries both in a frame of its own:

```json
{ "v": 1, "kind": "swap.frame",
  "message": "<base64url of the message JSON bytes>",
  "sig": "<base64url Ed25519 signature>",
  "cert": "<the sender app's signed certificate>" }
```

- **`sig`** is made with the sender app's signing key under the label `swap/frame/v1`, over the recipient identity and the message JSON bytes: the fields of a message's signature (Dispatch wire 2.3), under this protocol's own label. Binary values are base64url without padding (Dispatch wire 1.2).
- **`message`** keeps its exact bytes, so the commit names the quote in `refs` by the BLAKE3 of those bytes, as it would a message from the inbox (Section 5).
- **Checks.** The reader checks the frame as a recipient checks a message (Dispatch §3.4, Check order, rows 1 to 5): the certificate is signed by the identity key of the message's `from`, names that app, hasn't expired and verifies `sig`, and its hash is listed for the app in that identity's `identity.json`, read as in Dispatch §4.3 and at most 10 minutes old. The certificate holds the sending scope: `swap` for `swap.rfq`, `swap_provide` for `swap.quote`.
- **Not sealed.** TLS or iroh protects the channel. Over HTTPS the answer is `200` with a `swap.quote` or `swap.refusal` frame, as `application/json`.

- **Who is asking.** The provider checks the RFQ's frame whenever its price, limits or allowlist depend on who asks, which per-owner pricing does. A provider that prices the same for everyone may skip it, since only the owner the quote names can commit on it: the provider recomputes `terms_hash` with the commit's sender as owner, as it does today.
- **Rate limits and quotas.** The provider limits quotes per client address and per named owner, and live invites per owner, and registers a code only with a quote it issues. Its Dispatch holds at most `max_invite_codes` live codes (1,000 by default, Dispatch §6.3), and a code lives until its quote's `valid_until`, 300 s, so at the default the provider gives about 1,000 first-contact quotes every 5 minutes. Beyond that it answers `swap.refusal` with code `busy`. The Dispatch limits presentations of each code and appends of each admitted sender (Dispatch §7).
- **One presentation.** Even an admitted sender that supplies `Dispatch-Invite-Code` must present a usable code, and each presentation spends a use (Dispatch §7, Redeeming). So the wallet presents its code only with its first append to that provider. A commit sent again (Section 9.1) goes without it, and only a `403 not_admitted` to that send shows the first wasn't accepted, after which the wallet sends it with the code.
- **iroh beside HTTPS.** HTTPS is the baseline every wallet supports, and iroh is optional (ben-kaufman, #302). A provider on a home node, such as the Umbrel app, usually has no public HTTPS endpoint. iroh reaches it by its key, through NAT traversal and relays, and such a provider names iroh, alone or beside HTTPS. One that names only iroh is reachable only by wallets that support it. bitkit-core already speaks `direct/1`, so Bitkit supports both.

## 5. Message kinds

Every message has the Dispatch's common fields (Dispatch §5.3): `v`, `kind`, `msg_id`, `created_at`, `from`, `to`, `refs` and `body`. A reply names the message it answers as the first entry of `refs` (the BLAKE3 of its JSON bytes), replacing §8.1's `rfq_event_id`, `quote_event_id` and `commit_event_id`. Amounts are integer strings and times in a body integer Unix seconds, as on today's wire.

| Kind | From to | Carrier | Body | Answers |
| --- | --- | --- | --- | --- |
| `swap.rfq` | Owner to provider | Quote endpoint | `owner`, `offer_id` (when the record has one), `dir`, `from`, `to`, `amount_sat`, `atomicity_min`, `respond_by`, `valid_until` | |
| `swap.quote` | Provider to owner | Quote endpoint | §13.1 quote body, `atomicity`, `valid_until`, `sig` over `terms_hash`; outside the signed terms, `invite` on first contact | `swap.rfq` |
| `swap.commit` | Owner to provider | Dispatch | `terms_hash`, §13.1 commit body (`lock_profile`, `payment_hash`, `claim_pubkey` or `refund_pubkey` and `invoice`, `owner_ref`), the signed terms as `quote` | `swap.quote` |
| `swap.contract` | Provider to owner | Dispatch | `commit_hash`, §13.1 contract body, `sig` over `contract_hash`, `invoice_blob`, `lock` | `swap.commit` |
| `swap.status` | Provider to owner | Dispatch | `quote_id`, `swap_id`, `state` (the leg status), `detail` (the `SwapState`), optional `reference` (a txid), optional `claimable`, optional `preimage` | `swap.commit` or `swap.status_request` |
| `swap.status_request` | Owner to provider | Dispatch | `quote_id` | |
| `swap.list_request` | Owner to provider | Dispatch | optional `after` cursor | |
| `swap.list` | Provider to owner | Dispatch | the owner's swaps with `owner_ref`, as `SwapListResponse` | `swap.list_request` |
| `swap.refusal` | Provider to owner | Either | `code`, `reason` | Any request |

- **On the quote endpoint**, `swap.rfq` and `swap.quote` travel in the frame of Section 4, signed by each side's app key but not sealed, as the same JSON a message on the Dispatch carries. So the commit can name the quote in `refs` whichever carrier brought it.
- **`invite`** is a bearer secret, so it is not part of the signed terms, and the owner keeps it only until its commit is accepted.
- **No owner `sig`.** §13.1 has the owner sign `commit_hash` because `direct/1` could not authenticate the owner's app. On the Dispatch, the message signature binds the commit to the owner's app and identity. The wallet keeps that signed message, so the commit still verifies after a restore (Section 6).
- **`swap.contract`** is the §13.1 contract. The hold invoice stays in `invoice_blob`, so `contract_hash` is unchanged and a contract shown to a third party doesn't reveal the invoice.
- **`preimage`** appears only on a submarine swap, from `InvoicePaid` on. The provider learns it by paying the owner's invoice, and it gives the owner nothing against the provider: the lockup's claim branch also needs the provider's key. The owner checks it against the invoice's payment hash. A reverse swap's preimage is the owner's and never travels.
- **`owner_ref`** is required, so a restored wallet derives the swap's keys directly.
- **Refusal codes** are those of CLIENT_ADAPTERS.md "Refusal codes", plus `busy`: the provider can take no new owner now, as while its live invite codes are at the Dispatch's limit. The wallet asks again later, or asks another provider.
- **`state` and `detail`** are today's: the leg status `SwapState::leg_status` gives (`pending`, `in_transit`, `delivered`, `refunded`, `failed`, `delivery_failed`) and the provider's `SwapState` (CLIENT_ADAPTERS.md, "Paykit leg status"). `claimable: true` replaces the separate claimable hint: the provider sets it once a reverse lockup has `required_confirmations`.
- **Size.** Every message fits the 64 KiB envelope (Dispatch §5.1) with room to spare. On `direct/1` today a commit carrying its signed quote is about 1,350 bytes and a signed contract 1,048 to 1,208 bytes (CLIENT_ADAPTERS.md). The 1,000-byte budget of #119 no longer applies.

## 6. State on the owner's side

**Collection `swaps`** on the owner's Dispatch (Dispatch §10.3). Policy: read scope `swap`, write scopes `[swap]`, no create or delete scope, not permanent. Natural key: the `quote_id`, blinded with the naming key. One quote admits one swap, so it names the swap from before the commit to its end. Value:

```json
{ "v": 1, "provider": "<pubky id>", "dir": "reverse", "quote_id": "<uuid>",
  "quote": "<signed swap.quote>", "commit": "<signed swap.commit>",
  "contract": "<signed swap.contract>", "swap_id": "<uuid>",
  "lockup": { "address": "<bech32>", "script": "<hex>", "amount_sat": "250000", "timeout_block_height": 870144 },
  "state": "in_transit", "state_at": "<acceptance time of its swap.status>",
  "owner_ref": "bitkit-swap-v4:<43 base64url chars>",
  "observed": { "funding_txid": "<hex>", "claim_txid": "<hex>" },
  "paykit": { "attempt_id": "<16 bytes, base64url>" } }
```

- **Written before sending.** The owner writes the record, with the quote and the commit, to its own store and to the `swaps` collection before it appends `swap.commit`, as it persists the `SwapRequest` today (CLIENT_ADAPTERS.md, "Durable creation and recovery"). It adds the contract and the lockup it derived and checked from it before it funds anything.
- **Signed messages kept whole.** Each message is kept as sent or received: its exact JSON bytes, the signature, and the sender's certificate, from the inbox entry for a message on the Dispatch (Dispatch §5.2) and from the frame for a quote (Section 4). A restored wallet so still verifies the commit it sent and the provider's contract. This stands in for §13.1's owner signature.
- **No secrets.** Preimages and per-commit keys never enter a record or a message the owner sends. They derive from the wallet seed and `owner_ref`, so only the wallet that made the swap can claim or refund it.
- **Ordinary, not permanent.** A permanent record never reads as unwritten once written (Dispatch §10.3.1), and nothing here needs that: what stops a second swap is the provider's stored contract (Section 9.1), and what stops a second payment is Paykit's claim (Section 10). A permanent record also can't be deleted, and finished swaps would fill the identity's record keys, 100,000 live keys shared with every protocol (Dispatch §6.3).
- **Pruning.** An app deletes a swap's record 30 days after the swap is final: on a reverse swap, the owner's claim or the provider's refund has 6 confirmations, or the lockup was never funded and the hold invoice failed back; on a submarine swap, the provider's claim or the owner's refund has 6 confirmations, or the lockup was never broadcast. Its Paykit attempt, if any, is resolved too. The 30 days match the provider's retention, during which `swap.status_request` still answers. The wallet's own history keeps the swap.
- **Several devices.** Every write is compare-and-swap on the version read (Dispatch §10.3). An app whose write gets `409 conflict` merges its change into the record the answer carries and writes again:
  - `provider`, `dir`, `quote_id`, `quote`, `commit`, `contract`, `swap_id`, `lockup`, `owner_ref` and `paykit` are set once and never change. A write that would change one is a conflict the app doesn't apply: it stops acting on that swap and tells the user.
  - `state` comes from the `swap.status` with the later acceptance time, which `state_at` records.
  - `observed` keeps each txid once seen. A transaction replaced by fee bump gives way to the one that confirmed.
- **One driver.** Before it broadcasts a claim or refund, or bumps one, an app takes the swap's claim (Dispatch §10.2). The claim key is the `quote_id`, blinded with the naming key.
  - **`attempt`** with a fresh `attempt_id` and no `deadline`, since a reverse claim stays useful until the provider's refund confirms and a submarine refund has no deadline. `orphan_after` is, for a reverse swap, the lesser of 6 hours and half the time left before `timeout_block_height`, at 10 minutes a block, so another device can take over before the timeout; for a submarine refund, 24 hours. The app broadcasts only once a verified answer shows its own attempt current.
  - **`done`**, basis `owner`, with `evidence_ref` the BLAKE3 of the confirmed transaction, once its claim or refund has 6 confirmations.
  - **`failed`**, by the attempt's owner, only when nothing it broadcast can confirm: it broadcast nothing, or another transaction spending the lockup has 6 confirmations, as the provider's refund of a reverse swap. A broadcast that may still confirm keeps the attempt open.
  - **Abort.** On a reverse swap whose Lightning payment hasn't settled, the driver broadcasts nothing new from `CLAIM_ABORT_MARGIN` blocks before the timeout (Section 7.1). If it broadcast nothing, it writes `failed`. If it did, the attempt stays open until that claim or the provider's refund confirms.
  - **Taking over.** An app that finds the claim attempted by another app broadcasts nothing. Once the attempt is orphaned (its owner isn't current, or `orphan_after` has passed), it may write `unknown` after the user confirms (Dispatch §10.2, row 6) and attempt itself. Both drivers then spend the same lockup and at most one transaction confirms, so a takeover risks fees, not funds.

## 7. Flows

### 7.1 Reverse (owner pays Lightning, receives on chain)

1. The owner reads the providers' app records, asks the fitting ones for quotes (Section 4), and the user picks one. Quotes last 300 s.
2. The owner writes its record and its reply grant, and appends `swap.commit` to the provider's inbox, with the code on first contact.
3. The provider creates the hold invoice and appends `swap.contract` to the owner's inbox.
4. The owner checks the hash chain, the provider's signature and the lockup it derives, records the contract and the lockup, and pays the hold invoice.
5. Within `fund_within_secs` of accepting the payment, the provider funds the lockup and sends `swap.status` (`in_transit`, `LockupConfirmed`, the funding txid in `reference`). When the lockup reaches `required_confirmations` it sends `swap.status` again with `claimable: true` and `notify`.
6. The owner takes the claim (Section 6) and claims. The provider sees the preimage, settles the hold invoice and sends `swap.status` (`delivered`, `Claimed`) with `notify` once it sees the claim.

The failure paths are today's. While the Lightning payment is unsettled, the owner stops claiming `CLAIM_ABORT_MARGIN` (6) blocks before the timeout, and the hold invoice fails back. Once the payment has settled, the owner's claim outbids an unconfirmed refund and stops only on a confirmed one (#136). An owner who never claims has its payment held for up to 216 blocks.

**Exact amount under fee bumps.** When the claim pays someone else, such as a payee (Section 10), the payee's output must stay exact. The owner asks for a lockup of the payee's amount plus a claim fee budget, and its claim pays the payee's exact amount and returns the rest of the budget to the owner as change, above the dust limit. A fee bump lowers only the change. Past the budget, the owner bumps with a child that spends its change and adds its own coins. Today bitkit-core sizes a reverse lockup as the amount plus one claim fee at the quoted rate and claims to one output, so a bump lowers what the payee gets: that changes.

### 7.2 Submarine (owner pays on chain, receives Lightning)

Steps 1 to 3 are the same, with `refund_pubkey` and `invoice` in the commit. The owner records the contract and the lockup, then funds the lockup. Once it has `required_confirmations`, the provider pays the invoice within `fund_within_secs` and sends `swap.status` (`delivered`, `InvoicePaid`) with `preimage` and `notify`, then claims the lockup with the preimage. If the invoice is never paid, the owner takes the claim (Section 6) and refunds after `timeout_block_height` (144 blocks by default).

## 8. Status, wakes and retention

- **Every state change** goes to the owner's inbox as `swap.status`, which closes #141.
- **`notify`** is set only when the owner has to act or learn an outcome: `claimable` on a reverse swap, `delivered`, and the terminal states. The Dispatch rate-limits notifying writes per sender (Dispatch §5.1), and at most two per swap stay well inside it. This replaces the wake grant and the `swap.claimable` topic for swaps on this protocol.
- **Retention.** Inbox entries stay until every current target's cursor has passed them (Dispatch §6.3). The provider keeps a swap's contract and outcome, the preimage of a submarine swap included, for 30 days after it ends, as today, and answers `swap.status_request` from them.

## 9. Recovery

### 9.1 The provider accepts the commit, but the owner misses the reply

- **A stable reference before sending.** The `quote_id` and the exact commit are in the owner's record before the commit goes out (Section 6), and the commit carries `owner_ref`, so the provider files the swap under both.
- **First, the inbox.** The contract waits in the owner's inbox until its cursor passes it (Dispatch §6.3), so an app that crashed before reading it gets it on its next feed read.
- **Then ask.** If no contract or refusal comes within the time the owner allows, or a `missed` item may have covered it (Dispatch §8.2), the owner sends `swap.status_request` with the `quote_id`. The provider answers with the stored `swap.contract`, the first one stored for that commit, or a `swap.refusal`. Only `not_found` to that authenticated request shows that no swap exists; `pending` means the commit was admitted and its invoice is being recovered, and any other refusal settles nothing (CLIENT_ADAPTERS.md, "Durable creation and recovery").
- **Or send the commit again,** with the same body and a new `msg_id`, without the invite code (Section 4), since the Dispatch drops a second message with the same sender and `msg_id` (Dispatch §5.3). The provider answers an identical commit with the same contract, after a restart too, and refuses a changed one for a quote already accepted. A commit refused `403 not_admitted` both without and with the code was never accepted, so no swap exists for it.
- **Never a second swap for the same payment** while the first may exist: the owner takes no new quote for it until a contract arrives or the provider or its Dispatch shows there is none.
- **After a restore,** the `swaps` record or `swap.list_request` (matched by `owner_ref`) finds the swap.

### 9.2 The Dispatch is unreachable after funds are locked

Before it funds anything, the owner holds in its own store the signed quote, commit and contract, the `owner_ref`, and the lockup: script, address, amount and `timeout_block_height` (Section 6). The preimage and the keys derive from the seed. Claim and refund then need only the chain:

- **Reverse.** The owner watches the lockup address, claims with the preimage once the lockup has `required_confirmations`, and stops `CLAIM_ABORT_MARGIN` blocks before the timeout while its payment is unsettled. The provider settles its hold invoice from the preimage it sees on chain. Without the Dispatch the owner misses the `claimable` push, so it checks the chain whenever Bitkit runs.
- **Submarine.** The provider pays the invoice and claims on chain without the Dispatch, and its claim reveals the preimage, which is the owner's evidence (Section 10). With no claim by `timeout_block_height`, the owner refunds with its own key.

So no direct recovery call is needed: the Dispatch carries only status, which the chain also shows. Without the Dispatch the owner's devices can't take the swap's claim (Section 6), so a wallet with one device goes on alone, and one with several drives only from the device that funded the swap. The one case the wallet can't handle alone is a lost device while the Dispatch is unreachable, with its own store gone and the `swaps` record out of reach. A reverse swap then runs out: the provider refunds its lockup and the owner's Lightning payment fails back. A submarine refund has no deadline, since only the preimage lets the provider claim, so the wallet waits for the Dispatch or lists the swap at the provider. The `swaps` record also closes today's gap for submarine swaps: it holds the commit with the invoice, so a restore can rebuild the refund.

### 9.3 Restore from the seed

- The owner's `swaps` collection survives a lost device with the identity's other shared records (Dispatch §12.4). A restored wallet reads it, verifies the kept messages, re-derives each swap's secrets from its `owner_ref`, and resumes the claim or refund.
- A swap whose record write never committed is found through `swap.list_request` to the providers the wallet used, as `SwapListRequest` works today.

## 10. What paying with a swap needs (the Paykit side)

The rules belong to the Paykit team, in Paykit's spec next to its paying order (Paykit v0.2 §7), and ben-kaufman's team follows up with them (#302). This protocol gives them:

- **Attempt first.** The payer writes Paykit's `attempt` (Paykit v0.2 §7.2 step 1) before `swap.commit`. The paying app's swap adapter keeps the attempt, the provider and the `quote_id` in its own store, and the `swaps` record names the attempt. Paykit's records have no field for a swap (`payer_activity`, Paykit v0.2 wire 5.3), so another own app or a restored wallet finds the attempt through the `swaps` record. The attempt's `orphan_after` covers the swap's longest path. For a reverse swap that is until the owner's claim or the provider's refund confirms, since once the payment has settled the claim keeps bumping past the lockup's timeout (Section 7.1). The hold invoice's expiry bounds it in practice: it is at least `REFUND_CONFIRM_BLOCKS` plus `LN_HOLD_EXPIRY_DELTA` (42 blocks) past the timeout, and 216 blocks, about 36 hours, at the default 144-block timeout. A claim still unconfirmed by then leaves the attempt orphaned, not `failed`: the paying app keeps bumping it, and another own app takes the attempt over only with the user's confirmation (Paykit v0.2 §7.2). For a submarine swap, until the refund timeout plus a claim window.
- **Handoff.** Money moves when the owner pays the hold invoice (reverse) or broadcasts the lockup (submarine), not at the commit. The handoff window of Paykit v0.2 §7.2 applies to that step.
- **Amount check.** The payee's amount is exact (Section 7.1). The largest fee is the quote's service and on-chain fees plus the owner's claim fee budget.
- **Completion evidence.** The payer marks the request paid when it verifies the confirmed claim output paying the payee's address and amount (reverse), or a preimage matching the payee's Lightning invoice (submarine). The preimage comes from whichever arrives first: `swap.status` from `InvoicePaid` on, an answer to `swap.status_request`, the provider's claim on chain, or the payee's receipt. The payee verifies the payment as any other.
- **Funding is not payment.** A paid hold invoice or a confirmed lockup leaves the attempt open.
- **When `failed` is definitive** (ben-kaufman, #302). A provider's signed `swap.status` saying the invoice payment failed doesn't let the payer write `failed`. The payer can't verify what happened on Lightning between the provider and the payee: before the refund confirms the lockup is still live, and after it the status is still a third party's word, not authoritative evidence that the invoice went unpaid. So the payer writes `failed` automatically only when:
  - **submarine:** the wallet never broadcast the lockup;
  - **reverse:** the owner's own Lightning node shows the hold invoice failed back and the owner broadcast no claim, or the provider's refund of the lockup has 6 confirmations, so nothing can pay the payee.

  Otherwise the attempt stays open, blocks any automatic payment of the request, and only the payee's receipt or the user resolves it (Paykit v0.2 §7.2, "Failed means definitively not paid"). When it asks the user, the wallet shows the provider's failure status and a confirmed refund as context.
- **What the method declares** (Paykit v0.2 §7.2): the commit is idempotent on its `quote_id`, and its history is the provider's record, which answers `swap.status_request` until 30 days after the swap ends and doesn't depend on the paying device.

## 11. Security and privacy

- **Admission.** A provider's Dispatch admits an unknown owner only with a code from a quote it issued. Each code has one use and expires with its quote, and the quote it came with names its owner, so a copied code and quote let no one else commit.
- **Abuse.** Quotes and invites are rate-limited by the provider (Section 4), and admitted senders by both Dispatches (Dispatch §7).
- **Signatures.** The provider signs quotes and contracts with its app's signing key, and a verifier takes that key from the provider's certificate. A key change is an app certificate renewal (Dispatch §3.2), so the §13.1 `key_generation` members go.
- **Operators.** The quote endpoint learns the client's network address and the owner each RFQ names, for every provider the wallet compares. The provider's Dispatch operator learns which identities commit to swaps with it, through its reply grants, invite code hashes and their use. The owner's operator learns that the owner writes to the provider, through the owner's reply grant (Dispatch §19, decision 3). Contents are sealed.
- **Replay.** The Dispatch deduplicates by (sender, `msg_id`) (Dispatch §5.3). A commit sent again with the same `terms_hash` gets its stored contract, as today.

## 12. Transition

- **Swaps funded on today's wire finish there.** The provider answers the native `SwapMessage` and the §13.1 kinds over `direct/1` for every swap created on them until the swap ends and its 30-day retention passes. Claims and refunds need only the chain, so such a swap can finish or refund even without the wire, which carries only its status and listing. bitkit-core keeps today's client for its open swaps and starts new ones on this protocol only.
- **Bitkit moves** once bitkit-core can use the Dispatch client (`pubky-dispatch-client`) and Bitkit's signer knows the `swap` scopes (Section 2). Moving bitkit-core to the §13.1 wire first is skipped.
- **Retired** once no client uses them: terminal status over Homeserver DMs, the wake grant for `swap.claimable`, the Capability Descriptor under `/pub/paykit/ext/`, the `paykit-cap/subkey/v1` delegation, and #119.

## 13. Open questions

1. **The Paykit side.** Section 10 lists what paying with a swap needs; the Paykit team's spec of it follows (ben-kaufman, #302).
2. **More provider types.** When `liquidity/1` or another provider type returns: a protocol per type, or one shared protocol for Lightning services (S10).

Settled since the second draft: when `failed` is definitive (Section 10), iroh beside HTTPS (Section 4), the name (S1), the provider's permissions and quotas (Sections 2 and 4), the quote frame (Section 4), and the `swaps` record policy, merge rules and claim (Section 6). Settled before: first contact, the owner signature, offer freshness, where the Paykit rules live, the exact amount under fee bumps, and `liquidity/1`.

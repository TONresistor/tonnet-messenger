# Tonnet Messenger Protocol

**Version 0.5.0**

Tonnet Messenger carries public room messages and encrypted direct messages over TON QUIC. Each room has one sequencer that signs its history. Direct messages go through relays that hold them for the recipient. Messages stay off-chain.

The wire schema is in [protocol.tl](protocol.tl).

[Roles and keys](#1-roles-and-keys) / [Discovery and transport](#2-discovery-and-transport) / [Rooms](#3-rooms) / [Direct messages](#4-direct-messages) / [Payments](#5-payments) / [Wire limits and errors](#6-wire-limits-and-errors) / [Security](#7-security) / [TL encoding](#8-tl-encoding) / [Reference-client API](#9-reference-client-api)

## 1. Roles and keys

| Role | Key and responsibility |
| --- | --- |
| Sequencer | Holds the room key and sequencer node key for each of its rooms. Validates, orders, signs and stores room events. |
| Room replica | Uses its own node key to serve verified history and forward unchanged room traffic. Room service is always free. |
| DM relay | Uses its node key to advertise service, store encrypted messages for many inboxes and sign receipts. A relay selling paid tiers also holds a TON Payment Network key. |
| Client | Holds its user identity key, connects outbound, verifies room history, and sends and receives messages. It MUST NOT publish itself as a room node. |

A node can enable several roles. Only a room’s sequencer can append events or sign room state. If it goes offline, writes stop and replicas can still serve signed history. There is no sequencer handover.

### Conventions

MUST, MUST NOT, SHOULD and MAY have their [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html) meanings. Instructions in ordinary prose also specify required behavior. Examples and explicitly non-normative notes add no requirements. The [reference-client API](#9-reference-client-api) applies only to that client. Other implementations may use any language or API.

The negotiated wire version is 0.5 (major 0, minor 5). Software releases have separate identifiers. Incompatible changes to serialization, signatures, identifiers, authorization, event semantics or the required room transport require a new protocol version. An optional transport profile may keep the version only if it preserves canonical objects and verification rules.

### Keys and identifiers

All keys are Ed25519. Public keys and hashes are 32 bytes; signatures are 64
bytes. Textual keys and hashes use canonical unpadded base64url (43 characters).

| Identifier | Meaning |
| --- | --- |
| `room_key` / `room_id` | Permanent room identity and signing authority |
| `node_key` | Sequencer public key, pinned in genesis |
| `identity_key` | User identity, proposal author and DM endpoint |
| `seqno` | Canonical event number, starting at 1 |
| `message_id` | `seqno` for a message; zero for other events |
| `event_id` | Hash of the boxed event proposal |
| `relay_key` | A relay's node key; signs its card and receipts |
| `inbox_id` | DM inbox address of a recipient |
| `dm_id` | Hash of a boxed DM (`directMessageV3`), including its signature |

Notation: `TL(x)` is boxed TON TL serialization; `H(x) = SHA-256(x)`; `||`
concatenates bytes. See [protocol.tl](protocol.tl) for the declarations.

```text
keyid(pub)     = H(TL(pub.ed25519{key=pub}))
overlay_id     = H(TL(pub.overlay{name=room_key}))
sequencer_adnl = keyid(node_key)
identity_adnl  = keyid(identity_key)
inbox_id       = keyid(recipient_identity_key)
relays_overlay = H(TL(pub.overlay{name="tonnet-relays-v1"}))
rooms_overlay  = H(TL(pub.overlay{name="tonnet-public-rooms-v1"}))
```

### Signed room objects

Genesis fixes the room key, sequencer key, creation time, initial metadata, write policy and admins. The client pins genesis and rejects any conflicting genesis for that room. Genesis, room state and commits carry a room-key signature over `H(TL(the corresponding .toSign object))`.

| Object | Binding |
| --- | --- |
| Genesis | `genesis_hash = H(TL(roomGenesisV2))`, including the signature. Initial signed state references this hash. |
| Commit | `commit_hash = H(TL(committedEventV2))`, including the signature. The signed commit binds the proposal hash. The first commit’s previous hash is 32 zero bytes. |
| Room state | Binds the revision sequence number and hash. |

Creation and commit times are positive Unix seconds. Reject a genesis more than 300 seconds in the future. Historical proposal timestamps are independent of the current clock.

## 2. Discovery and transport

### Join a room

1. Resolve the room alias, if supplied, through [TON DNS](#ton-dns).
2. Derive the room overlay ID and discover nodes through TON DHT.
3. Select a reachable `adnl.address.quic` endpoint and authenticate it.
4. Fetch genesis, signed state and canonical history. Verify the history and derived state before exposing the room.

A known node ADNL ID is a discovery hint. Always verify the room against its key. Ephemeral ADNL keys may access the DHT.

### Find peers

Nodes publish `overlay.nodes` under `dht.key{id=overlay_id, name="nodes",
idx=0}`, with `pub.overlay{name=room_key}` and `dht.updateRule.overlayNodes`.
Each `overlay.node` binds the node public key, overlay ID and Unix-second
version; its signature covers boxed
`overlay.node.toSign{id=keyid(node_public_key), overlay=overlay_id, version}`.
Verify these signatures and overlay IDs before resolving node addresses through
the signed ADNL `address` record. The reference implementation accepts node
versions at most ten minutes old or sixty seconds in the future.

After the DHT lookup, exchange signed `overlay.node` lists with `overlay.getRandomPeers`. Each answer includes the responding node and at most seven others. Consider at most 16 advertised nodes. The 768-byte DHT value holds about five nodes and supplies an initial set of peers, not a complete membership list.

### Global overlays

The room overlay contains its sequencer and replicas. The two global overlays use the same DHT lookup and peer exchange.

| Overlay | Publishers | What peers can fetch |
| --- | --- | --- |
| `relays` | Every relay | Its own signed `relayCardV1`, via `getRelayCardV1`. |
| `public-rooms` | Sequencers | Fresh, verified `roomCardV1` cards, including cards fetched from neighbours, via `getRoomCardsV1`. |

`getRoomCardsV1.limit` uses the query-page limit. Members publish their signed overlay node under the overlay’s DHT key and exchange peers. Other nodes pull the cards.

A relay signs its card with its node key, binding its QUIC addresses, services and offers. A sequencer signs each room card with its room key, binding the sequencer key, optional `.ton` alias, name and description. Verify the signature. Show the alias only if its `msg_room` record resolves to the room key.

The owner re-signs its card every five minutes. Accept a signed Unix-second `version` at most 600 seconds old and at most 60 seconds in the future. For the same key, a higher version replaces a lower one.

### Service bits

Relay-card `services` and capability `flags` use these bits:

| Bit | Meaning |
| --- | --- |
| 1 | Reserved; relays serve no room |
| 2 | DM service |
| 4 | Paid tiers |

Bit 1 MUST be 0 in a relay card or offer; a receiver rejects either with it
set. Nodes send bit 1 as 0 in capability `flags`; receivers ignore that bit in
`flags`. Offer masks and payment-key requirements are specified in
[Offers and tier selection](#offers-and-tier-selection).

### Connection profile

| Property | Required value |
| --- | --- |
| Transport | QUIC v1, ALPN `ton` |
| Authentication | TLS 1.3 raw public keys (RFC 7250), mutual Ed25519 |
| Framing | Native TON `quic.query`, `quic.answer`, `quic.message` |
| Endpoint identity | `keyid(peer_public_key) == expected_adnl_id` |

Use TON SNI `<first 32 hex characters>.<last 32 hex characters>.adnl` from the expected node ADNL ID. Reject wrong-key endpoints. Clients MUST NOT downgrade room traffic to classic ADNL. TON QUIC uses no HTTP/3, application hello or device binding.

The overlay field is the ID derived for the target overlay. Each stream carries one boxed request. A query gets its boxed answer on the same stream. A message has no application response. FIN ends the object. There is no additional length prefix, query ID or TON `overlay.query` / `overlay.message` envelope.

| Request | Encoding |
| --- | --- |
| Room reads, submissions and `getRandomPeers` in any overlay | Wrap in `tonnet.overlayQueryV1{overlay, tier=0, query}`. |
| `batchV2` | Wrap the outer query only. Its read-only subqueries are unwrapped. |
| Inbox, card, capability, payment and `getTime` queries | Send bare. A DM deposit carries its own offer tier. |

Reset the stream for an unwrapped overlay-scoped query. For a wrapped query, check in this order:

1. **Overlay.** If the node does not serve it, return `overlayRejectedV1` with code 19. The client tries another node. Code 2 is reserved for a wrong-room proposal.
2. **Tier.** If non-zero, return `overlayRejectedV1` with code 1.
3. **Inner query.** Process it and return its answer.

### Capabilities

Every node accepts `overlayQueryV1` and answers bare `tonnet.getCapabilities` with `version_major`, `version_minor` and [service flags](#service-bits). Never rate-limit this probe by resetting the stream. Use peers supporting at least 0.5 and the version required by the request.

Probe on each new connection. Until a valid answer arrives, version and flags are zero. An undecodable query causes a stream reset. After one reset, retry once on a fresh stream. After two, stop using that peer until a later connection probes successfully and remove it from the relay set. Resets do not affect its score. A relay timeout or malformed answer adds 1 to unreliability.

### TON DNS

Aliases use standard `dns_text#1eda` records:

| Category | Key | Complete record value |
| --- | --- | --- |
| `msg_room` | `H("msg_room")` | Canonical room key |
| `msg_id` | `H("msg_id")` | Canonical user identity key |

Values have no prefix or wrapper. DNS is an alias, never the canonical identity.

This refers to the text value, not its on-chain encoding: the record remains
`dns_text#1eda` followed by TL-B `Text` (chunk count and length-prefixed
chunks), not a snake string. Local inputs are trimmed and lowercased. Accepted
names end in `.ton` or `.t.me`, have nonempty labels containing only `a-z`,
`0-9` and `-`, and have no leading or trailing hyphen in a label. `.t.me` labels
also accept `_`. Signed claims must already use this normalized form. Both
namespaces use the configured TON DNS root and standard resolver delegation.
`.t.me` aliases refer to on-chain collectible usernames with DNS records, not
arbitrary Telegram accounts.

Clients, sequencers and replicas support both `.ton` and `.t.me` claims.

When a proposal includes `author_domain`, it MUST be lowercase and the sequencer
MUST resolve `msg_id` to exactly `author_key` before committing. Positive
results may be cached for five minutes. Invalid or unavailable claims are
rejected; later DNS changes do not rewrite history or transfer roles. DMs
resolve and re-check `msg_id` on both ends ([direct messages](#4-direct-messages)).

A domain-link helper prepares a transaction to the domain NFT contract. Only the owner’s wallet authorizes it. Confirm the association by resolving the published record. For a collectible `.t.me` username, check `get_telemint_auction_config` and refuse to prepare a transaction during an unsettled sale or auction. Listing state can change before wallet approval.

## 3. Rooms

### Membership and forwarding

For a directly connected client, the author key MUST equal the authenticated
peer key. A verified room replica may forward the original signed proposal. A
member sends its proposal to the sequencer directly or through a room replica.
The sequencer broadcasts each commit to its room node peers and client members;
room replicas forward and retain verified commits for later readers. A client
connection becomes a member on its first room query other than `getRandomPeers`
and `getTime`, after selection of an overlay the node serves and before
processing the room query. Membership is scoped to each room; a node delivers a
room's commits only to that room's members.

A room-only node closes a member connection after 150 seconds without a room query and any other client connection 30 seconds after opening. For a node also serving DMs, use the [shared connection rules](#relay-connections). Membership lasts until the connection closes. The client sends no keepalive. On reconnection it resumes from its room cursor and fetches and subscribes to inboxes again.

### Submit a proposal

An author signs a typed proposal containing the room, identity, optional name
and domain, random nonce, timestamp and event body:

```text
body_hash       = H(TL(body))
proposal_digest = H(TL(eventProposalV2.toSign{
                    room_id, node_key, author_key, author_name, author_domain,
                    nonce, timestamp, body_hash
                  }))
author_signature = Ed25519(identity_private_key, proposal_digest)
```

The sequencer checks for an exact proposal already in durable history **first**. Return its existing commit, without allocating a sequence number or rechecking time, DNS or permission. For a new proposal:

1. Verify the room, signature, [live timestamp](#room-time) and domain claim.
2. Reject a reused author nonce within its retention window.
3. Check [authorization](#authorization).
4. Allocate the next `seqno` and link the previous commit hash.
5. Sign and atomically persist the event, projection, nonce and head.
6. Return and broadcast the durable commit.

For both `submitAcceptedV2` and `submitDuplicateV2`, clients and forwarding replicas verify that the commit carries the submitted proposal ID. A different ID is a protocol error.

### Room time

`committed_at` is the sequencer's clock. The sequencer MUST sign `committed_at =
max(now, previous committed_at)`, allowing equal timestamps. Readers require
positive commit times but MUST NOT reject a historical commit merely because its
`committed_at` is lower than its predecessor's.

Only the sequencer supplies room time. It rejects with code 3 a proposal whose timestamp differs from its local
clock by more than 300 seconds. The time of a room replica or relay MUST NOT be
used for any room timestamp.

When the sequencer is reachable directly, the client queries `tonnet.getTime` on
a connection authenticated by the pinned genesis `node_key` and stamps the
proposal with that time. If its session peer is a room replica, it dials the
sequencer for this calibration, then submits over its session. Calibration may
be cached for five minutes, MUST be invalidated on session or identity changes,
and fails with `CLOCK_SKEW` if sequencer time differs from the local clock by
more than 300 seconds.

**Replica-only writes.** A member that reaches the sequencer only through a room
replica stamps the proposal with its own clock; the sequencer's ±300-second
check is then the only freshness bound. Writes fail with `SEQUENCER_UNAVAILABLE`
only when the sequencer cannot be reached directly or through a room replica.

### Authorization

The holder of `room_key` is the non-delegated owner.

| Event | Authorized authors |
| --- | --- |
| Message | Everyone when `anyone_can_write=true`; otherwise owner and admins |
| Metadata / write policy | Owner and admins |
| Pin / unpin | Owner, admins and moderators |
| Grant / revoke moderator | Owner and admins |
| Grant / revoke admin | Owner only |
| Ban / unban | Owner and admins; banning an admin is owner only |

Roles target identity keys. Only the room key signs the admin list. A domain owner’s wallet can publish the room alias on-chain but has no authority to sign room data.

| Ban or unban condition | Result |
| --- | --- |
| Banned author submits a new proposal | Reject with code 6 at the authorization step. |
| Admin tries to ban an admin, including itself | Reject with code 6. Only the owner may ban an admin. |
| Attempt to ban the owner (including self-ban), ban an already banned key or unban an absent key | Reject with code 8. |
| Ban would exceed 256 banned identities | Reject with code 9. |
| Valid ban | Remove all the subject’s roles and add its key to the banned list. |
| Valid unban | Remove the key from the banned list. |

`eventBanV1` and `eventUnbanV1` are signed, state-changing events. Replicas fetch updated signed state after either event, as for other state changes. A sequencer may temporarily reject a source with code 9 for abuse control without recording a ban.

### Current room state

Sequencers sign only `roomStateV3` as current state. Clients and replicas accept only V3 from peers. Peer-supplied V2 is malformed and produces `PROTOCOL_ERROR` at the client API.

Admin, moderator, ban and pin lists are unique. Sort keys lexicographically by raw bytes, including initial admins. Sort pins numerically. The owner cannot gain or lose a delegated role. Admin and moderator are independent roles. Reject grants of an existing role, revocations of an absent role, duplicate pins and unpins of an unpinned message. Pins must reference existing messages.

All text is valid UTF-8. Room names are nonempty and contain no control characters. Descriptions cannot contain NUL.

### Verify and replicate

Clients and room replicas MUST verify genesis, proposal and commit signatures,
contiguous sequence numbers, previous hashes and authorized state transitions. A
valid signature alone is insufficient. Gaps MUST be repaired before later events
are accepted; submit responses and broadcasts use the same deduplication and
verification rules. Replay the verified history and compare the signed
room state with the state derived at its revision. Reject a mismatch.

| Read | Result order |
| --- | --- |
| `getEvents(after_seqno)` | Later canonical events, ascending |
| `getMessagesRecent` | Latest messages, in display order |
| `getMessagesBefore(message_id)` | Earlier messages, in display order |
| `batch` | Read-only subqueries and their answers, in request order |

Read limits are listed in [wire limits and errors](#6-wire-limits-and-errors). A batch item exceeding
the remaining answer budget receives code 9 without invalidating earlier items.
All subsequent batch items also receive code 9. Successful items use code 0 and
contain the boxed read result; failed items contain no result data.

Room replicas MUST persist only verified canonical data. A room replica syncs
first from a healthy node peer of the room, replica or sequencer, then from the
sequencer. `ready=true` requires its signed state to cover the latest
state-changing commit. A room replica may serve verified reads while the
sequencer is unavailable; it MUST NOT invent a write result.

`RoomState` is signed; `RoomStats` is not. Presence, node role and readiness
MUST remain separate from verified state. The client's exposed `latest_seqno`
comes from its locally verified event chain.

### Broadcasts

Canonical events are carried in `tonnet.broadcast` wrappers with `flags=0` and
`overlay.emptyCertificate`, signed by the room key. DMs are not room broadcasts
([direct messages](#4-direct-messages)).

```text
broadcast_id = H(TL(tonnet.broadcast.id{
                 src=keyid(source_key), data_hash=H(data), flags
               }))
signature    = Ed25519(source_private_key,
                      TL(tonnet.broadcast.toSign{hash=broadcast_id, date}))
```

The wrapper signature and live freshness MUST be verified independently of the
inner payload. Nodes deduplicate broadcasts and forward them unchanged.

Use the receiver’s local clock for broadcast freshness. Drop a broadcast without forwarding if its source is not a served room key or its data is not an accepted canonical room event. Dropping an unsupported payload or a broadcast from an unserved room carries no penalty. An invalid outer signature penalises the sending peer. Room overlays MUST NOT accept, store, forward or push DMs, including on a node that also offers the DM service.

### Local store compatibility

One node key and store serve all configured rooms and inboxes. Local schema
migration preserves room genesis, signed state, head, events, messages, pins,
roles, nonces and node identity. Sequencer startup also preserves its room key
and genesis; genesis pins the sequencer key.

If locally stored current state is `roomStateV2`, its sequencer re-signs it as
`roomStateV3` with the same revision and fields and an empty banned list. This
conversion is checked on every startup. It occurs in the schema-migration
transaction where possible; otherwise a later startup repairs an interruption
between migration and conversion. A room replica is not ready until it has
synced verified V3 state. Clients replace cached V2 state with verified V3 state
even at the same revision. V2 decoding is for local store migration only, not
peer state exchange.

## 4. Direct messages

A DM is signed by its sender and encrypted end to end. It has no canonical sequence number or read acknowledgement. A relay stores the envelope for the recipient until acknowledgement or expiry and pushes new deposits over an active subscription. Relays see the sender key, recipient inbox, sizes and times. The envelope provides neither sender anonymity nor forward secrecy.

### Encrypt and sign

```text
secret = X25519(convert(identity_private_key), convert(recipient_public_key))
key    = SHA-256("tonnet-dm-v2" || secret)
aad    = H("tonnet-dm-v3") || from_key || to_key
box    = nonce(12) || AES-256-GCM(key, plaintext, aad) || tag(16)
```

Here the GCM term denotes ciphertext without the separately shown tag. The nonce
is cryptographically random. Ed25519 identities use the TON Ed25519-to-X25519
mapping. Plaintext is valid UTF-8, at most 1400 bytes; the complete box is
28–1428 bytes. Validate plaintext before encryption and after decryption.

`tonnet.directMessageV3{from_key, to_key, author_name,
author_domain, created_at, expire_at, ciphertext, signature}`. The sender signs
`H(TL(directMessageV3.toSign{...}))` with its identity key. `dm_id =
H(TL(directMessageV3))`, including its signature. `author_domain` is an optional
sender alias claim; empty when absent. Only the DM constructors declared in
[protocol.tl](protocol.tl) are accepted.

### Find the recipient’s relays

```text
inbox_overlay   = H(TL(pub.overlay{name = H("tonnet-inbox" || inbox_id)}))
dht_key         = dht.key{id = inbox_overlay, name = "nodes", idx = 0}
rank(relay)     = H(inbox_id || relay_key)            (ascending)
```

A relay holding messages for an inbox publishes its self-signed `overlay.node` under `dht_key` using `dht.updateRule.overlayNodes`. Refresh it every 60–100 seconds. The update rule discards entries older than 600 seconds and retains what fits in 768 bytes. Holders join `inbox_overlay` and exchange peers using wrapped `getRandomPeers`.

The inbox DHT record is an initial list of holders. The sender and recipient use the same ranking over the global `relays` overlay. Rank keys by ascending `rank(relay)`.

### Send a DM

1. Resolve the recipient’s canonical identity key, directly or through `msg_id`. Stop on resolution failure.
2. Choose at most five relays whose cards accept the size. Start with holders listed under the inbox DHT key. If fewer than five are selected, add at most one relay the sender uses for its own inbox, choosing the one with lowest unreliability. Fill remaining slots from the ranking. After a rejection, never search below the top five ranked relays.
3. Encrypt and sign the envelope. Set `created_at` from the sender’s clock. The interval to `expire_at` must fit the shortest retention offered by the chosen relays.
4. Send bare `inboxDepositV1{message, tier}` to each selected relay using the sender’s identity key as the QUIC key.

### Accept a deposit

The relay processes these checks in order. On rejection, return `inboxRejectedV1{code, message}` without storing the message.

| Step | Check | Outcome |
| --- | --- | --- |
| 1 | Parse the request. | Malformed → 1. |
| 2 | Verify the signature and match `from_key` to the authenticated peer. | Failure → 5. |
| 3 | Look up `dm_id`, including retained receipts after deletion. | If found, return the receipt immediately. No new storage, push or debit. |
| 4 | Find the requested tier in the current card. | Missing offer → 17. |
| 5 | Apply the offer and relay limits. | `created_at` outside ±300 s of the relay clock → 3. Excess size or retention → 9. Recipient quota, sender rate or relay full → 16. |
| 6 | For a paid tier, check the balance and take an in-flight slot in one admission step. | Insufficient balance → 17, then exhausted slots → 16. See [paid deposits](#paid-deposits-and-debits). |

Store the accepted deposit under `inbox_id = keyid(to_key)`. Return a relay-signed `inboxReceiptV1{relay_key, dm_id, inbox_id, expire_at}` with the envelope’s expiry. Delete the message on ack or at expiry, whichever comes first. Retain its ID and receipt until at least `created_at + 300` seconds so a retry within the live window can still return the receipt.

The sender verifies the signature, matches `relay_key` to the authenticated QUIC peer, and matches the ID, inbox and expiry to the envelope. The first valid receipt gives the DM status `stored`. Aim for three receipts across at most five relays. With no valid receipt, the send fails. A receipt confirms relay acceptance, not delivery.

### Fetch an inbox

Discover inbox holders through the inbox DHT key and peer exchange. Ask every reachable holder for peers in `inbox_overlay` and consider at most 16 advertised nodes. Fetch from the discovered holders and the five top-ranked relays, up to three relays at a time. Empty answers are free and carry no penalty.

1. Request `getInboxChallengeV1{inbox_id}`. The relay returns `inboxChallengeV1{nonce, expire_at}`. Allow at most four outstanding challenges per connection, then answer 16.
2. Build `inboxAuthV1{recipient_key, nonce, signature}`. Sign `H(TL(inboxAuthV1.toSign{relay_key, inbox_id, nonce, expire_at}))`. Require `keyid(recipient_key) == inbox_id`. The proof is valid only on that QUIC connection until `expire_at`.
3. Fetch `getInboxV1{auth, after, limit}`. Set `after` to the saved cursor, or zero on first fetch. The relay assigns increasing deposit numbers per inbox and never reuses them. It returns envelopes in deposit order with `has_more`. Set `last_seqno` to the number of the last envelope on this page, or to `after` if the page is empty.
4. Apply the [recipient checks](#recipient-checks). Acknowledge durably stored or intentionally dropped messages using `inboxAckV1{auth, ids}`, at most 256 IDs per request. After each completed page, save `max(cursor, last_seqno)` durably for this relay and inbox. Deleting acknowledged messages does not invalidate the cursor.

Challenge, fetch and ack use their respective `inboxChallengeRejectedV1`, `inboxPageRejectedV1` and `inboxAckRejectedV1` results. Codes are 18 for invalid or expired proof, 1 for malformed requests and 16 for rate limits.

### Receive live pushes

**Subscribe.** A valid fetch answered with `has_more=false` subscribes that QUIC connection until proof expiry or disconnection. Each connection holds one subscription. A later final page replaces it, even for another inbox.

**Relay.** For each later deposit, assign its number and enqueue `inboxPushV1{seqno, message}` atomically with storage. Each deposit falls in the page or is queued for push. Send one-way `quic.message` objects in sequence order above the page’s `last_seqno`, within the QUIC payload limit. All outbound messages on the connection, including room broadcasts, share 32 queue slots. If full, close the connection and keep the deposits.

**Recipient.** Accept pushes only on a subscribed connection or while a fetch for that inbox is outstanding on it. A push stream may finish before the page response that subscribed it. Apply the same checks and ack as for a fetched envelope. A push neither deletes the deposit nor incurs a debit. **Never advance the fetch cursor on push**: concurrent streams may finish out of order.

**Reconnect.** Subscribe on every relay fetched from, including holders discovered outside the ranking. Renew before expiry with a fresh challenge and a fetch from the saved cursor. After closure, reconnect or subscription expiry, fetch from that cursor. This recovers still-stored deposits and deduplicates messages already received.

### Recipient checks

For every fetched or pushed envelope, verify the sender signature and that `to_key` is the recipient’s own key. Deduplicate by `dm_id` across relays. Decrypt and validate the plaintext.

| Condition | Recipient action |
| --- | --- |
| Invalid envelope, failed decryption, invalid plaintext or duplicate ID | Drop without showing or storing another copy. Ack and continue with the next envelope and page. |
| `expire_at + 300` seconds is at or before the recipient’s clock | Drop without showing and ack. |
| Signed `author_domain` does not resolve through `msg_id` to `from_key` | Discard the alias only. |
| Valid new message | Store durably before ack. Display `created_at` as the sender’s claimed time. Do not apply the relay’s ±300 s deposit-time check. |

Ack every relay that returned the message. Remember an accepted ID until its expiry plus 300 seconds. This suppresses duplicate display while still releasing the copy held against each inbox’s quota.

### Relay connections

A relay closes an idle client connection after 30 seconds. Use 150 seconds for an inbox subscriber or a room member on a node that also serves DMs. Start the timer when the connection opens. Reset it on every answered request (including rejections) and every push sent to a subscriber. On a combined node, room and DM activity both count. Never close for idleness while a request is in flight.

### Relay scoring

| Observation | Effect |
| --- | --- |
| Capabilities probe reset twice | Not scored; drop it from the relay set |
| Quota exceeded or prepaid balance insufficient (codes 16, 17) | Not scored; ask another |
| Malformed request (code 1) | Not scored: a client bug, such as a non-zero tier on a free query |
| Timeout or no answer | Unreliability +1 |
| Successful answer | Unreliability −1, not below zero |
| Malformed answer | Unreliability +1 |
| Invalid signature, such as on a receipt | Local ban of that relay key (see below) |

A relay is picked at random with weight `2^(F − (u − u_min))`, excluding relays
whose `u − u_min > F`, with `F = 10`. When the relay set is full, the most
unreliable relay is dropped if its `u > 5`; otherwise a random one is replaced.
Scores are local, unsigned and never shared. An empty inbox page is a successful
answer.

Each relay key has a ban duration `d`, starting at 60 seconds. An offence bans
the relay until `now + d`, then sets `d = min(3600, 1.5 * d)`. Every valid answer
sets `d = max(60, d / 1.5)`. `d` is kept after a ban expires, so a relay that
offends again soon is banned longer. The table is bounded at 4096 entries. When
it is full, the entry with the lowest `d` is evicted, and among equal `d` the
least recently updated one.

## 5. Payments

Only DM deposits can incur a charge. Room traffic, peer discovery, card, capability, time, inbox challenge, fetch, push, ack and payment operations are free. Only the deposit tier selects a service offer. The tier on an [overlay wrapper](#connection-profile) must always be zero.

### Offers and tier selection

A relay card advertises one or more offers with distinct tiers. Each offer sets its maximum object size, retention, request rate and per-recipient quota. A relay may refuse a paid request when full.

| Field | Rule |
| --- | --- |
| Offer `services` | Nonzero subset of the card’s service bits, excluding bit 4. In 0.5 this gives 2 (DM). |
| Tier 0 | Free only if the relay offers it. Ignore `price_nanoton` and `unit_bytes`. |
| Paid tier | Positive `price_nanoton` per positive `unit_bytes`. Requires an offer for that tier and sufficient prepaid balance. |
| Card without bit 4 | No paid offer. The payment key is 32 zero bytes. |
| Card with bit 4 | At least one paid offer and a nonzero payment key. |

Reject a card that violates these rules or the relay-card address limit. A missing deposit tier or insufficient balance gives code 17 in the [deposit validation order](#accept-a-deposit).

Paid tiers use the TON Payment Network (TPN). TPN defines channel opening, routing and on-chain disputes. The following rules define when Messenger credits a payment.

### Prepaid balances

A relay keeps a durable prepaid balance per authenticated
client key and paid tier. Payments credit it; stored paid deposits debit it. The
record contains:

- `balance_bytes`: a signed 64-bit count of paid bytes, allowing the bounded
  overdraft defined under [paid deposits](#paid-deposits-and-debits);
- `remainder_nanoton`: paid nanoton not yet converted into units.

The paid bytes of a deposit are the serialized boxed TL bytes of
`inboxDepositV1` plus its boxed receipt, without QUIC framing. The client key is
the authenticated QUIC peer key for both `relayPaymentV1` and deposits. Balances
do not expire and survive restarts. Their funds are secured by settlement
independently of whether the balance has been spent.

### Client payment procedure

1. Generate a fresh Ed25519 channel key for each virtual channel. Open a send
   conditional to the relay's `payment_key` with `CreateSendConditional` and
   wait until `GetVirtualChannelMeta` reports `Active`. The channel MUST be
   opened without a final state (`withFinalState = false`). A channel opened
   with one is rejected with code 17 and credited nothing, even if TPN later
   collects it; this loss is accepted by the client. Capacity is at least the
   tier's `price_nanoton`. The relay accepts new states only with at least
   300 seconds remaining before the safe deadline. A channel pays one tier
   for one client key.
2. To top up, sign a TPN `VirtualChannelState{Signature, Amount}` whose
   cumulative `Amount` is k × `price_nanoton` above the previous state, for
   k ≥ 1 units. Save it on the client's own TPN node with
   `AddConditionalResolve`, then send
   `tonnet.relayPaymentV1{tier, channel_key, state, final}`. The `state` is the
   BoC of the signed state. Set `final` when remaining capacity cannot buy
   another unit.
3. After a timeout or reset, retry with the same state. The relay returns the
   current balance without crediting twice.
4. Track the last received `balance_bytes` minus the paid bytes of later paid
   deposits answered with receipts, excluding duplicates. Top up before this
   balance falls below the next paid deposit's bytes. If this count is lost,
   or code 17 is received, resend the last state to obtain the current balance
   at no charge, or pay again. There is no separate balance query.

### Relay credit procedure

Use this order for `relayPaymentV1`. A retry must be able to recover a balance even after the offer changes or the channel closes.

1. **Decode and authenticate.** Parse the state (failure → 1). Require positive `Amount` and a valid signature under `channel_key` (failure → 17).
2. **Handle retries.** Lock the channel key. Resolve any [pending credit](#pending-payment-recovery) first and reread the durable record. A different bound client key or tier → 17. If `Amount ≤ last_credited_amount`, return the current balance immediately.
3. **Check the offer and collateral.** Require the paid tier in the current card. Read `GetVirtualChannelMeta(channel_key)`. Require all of the following, otherwise return 17:
   - `meta.Incoming` set, `meta.Outgoing` unset, status `Active`.
   - `meta.Incoming.Conditional` parses as `ConditionalVirtualChannel`, with `Capacity ≥ price_nanoton` and `GetAction().GetAffectedCoins()[0].BalanceID == GetTONBalanceID()`.
   - `GetActiveChannel(meta.Incoming.ChannelAddress)` succeeds and `FindConditional` finds the incoming conditional by hash in the base channel’s `Their.Data.Conditionals`.
   - `meta.LastKnownResolve` is nil or its amount is at most the last credited amount. This excludes channels opened with a final state.
4. **Check time.** Require `meta.Incoming.SafeDeadline − now ≥ 300` seconds, otherwise 17.
5. **Check capacity.** Require `Amount ≤ Capacity`, otherwise 17. A payment key belongs to exactly one relay key and its store. Only a never-credited channel starts with `last_credited_amount = 0`.
6. **Record and verify.** Durably save a pending record with channel key, client key, tier, amount, final flag, current price and unit size. Call `AddConditionalResolve(channel_key, state)` under the lock and reread the channel. Require `LastKnownResolve.Amount ≥ Amount`. On fresh reads, repeat the active status, active base channel, conditional presence and deadline checks. If all checks pass, proceed to [Apply credit](#apply-credit) with the held amount. On failure, answer 17. Clear pending only if the resolve is nil or its amount is at most the last credited amount. Otherwise retain it for recovery and settlement.

### Apply credit

Use the held amount and the pending record’s client key, tier, final flag, price and unit size. Serialize all credits and debits to the same balance across channels. In one durable write:

- On first credit, bind the client key and tier. Store the held amount as the new credited amount and store the final flag.
- Compute `total = (held amount − previous credited amount) + remainder_nanoton`. Add `floor(total / price_nanoton) × unit_bytes` to `balance_bytes`, repaying overdraft first and saturating at 2⁶³ − 1.
- Store `total mod price_nanoton` as the new remainder and clear pending.

Return `relayBalanceV1{tier, balance_bytes}`. Use arbitrary precision for amounts and deltas. TPN’s TL-B `VarUInteger 16` can occupy 15 bytes. The remainder fits in signed 64 bits because it is below the positive price.

### Collectibility

Credit requires one of two facts verified **after** TPN stores the state:

| Fact | Evidence |
| --- | --- |
| Held while open | Virtual channel `Active`, active base channel, incoming conditional present in `Their.Data.Conditionals`, safe-deadline margin ≥300 s. |
| Executed off-chain | Virtual channel `Closed`. TPN persists this status in the transaction saving the mutually signed base-channel state that executes the conditional, using the resolve held when closure set `WantClose`. |

For an open channel without a final opening state, TPN can collect the held resolve through `CloseConditional` or on-chain if the payer closes the base channel. The safe deadline accounts for the on-chain close period and minimum safe virtual-channel timeout. The latest state challenges an older one. The payer cannot remove an unexpired conditional without the relay signature, and cooperative closure is refused while it remains.

Serialize both `AddConditionalResolve` and `CloseConditional` under the channel lock so concurrent calls cannot overwrite the evidence. Reject final-state openings before either call. TPN’s other autonomous received-channel close path starts after the base channel leaves `Active`. No other TPN status establishes collectibility. SDK success alone proves neither storage nor collection, and TPN exposes no per-conditional on-chain execution result.

### Pending payment recovery

Under the channel lock, recover pending credit at startup before the settlement scan and before processing another payment for that channel. Read `GetVirtualChannelMeta`.

| Evidence, in order | Action |
| --- | --- |
| Held amount ≥ pending amount **and** a collectibility fact holds on current reads | [Apply credit](#apply-credit) using the held amount, even if it exceeds the pending amount up to channel capacity. Use the recorded terms. Skip new-payment admission checks. |
| Resolve is nil or held amount ≤ last credited amount | Clear pending without credit. |
| Anything else, including unreadable metadata | Retain pending and credit nothing. The channel can still become `Closed`. |

An unexpected held state blocks a new payment. Once recovery applies the credit, a retry returns the balance.

If the base channel leaves `Active` before credit and the virtual channel never becomes `Closed`, the client receives no credit even if TPN collects on-chain. The client also bears the loss from opening a channel with a final state. Reject payments with `relayPaymentRejectedV1` code 1, 16 (relay full) or 17. The unsigned balance is used only to decide when to top up.

### Paid deposits and debits

At the paid-admission step, a deposit of tier T ≠ 0 requires the
authenticated client's tier-T balance to cover the deposit's paid bytes
(otherwise 17) and fewer than four admitted, not-yet-answered paid deposits for
that client key (otherwise 16). Checking the balance and taking a slot is one
atomic step per key, serialized with credits and debits. Slots are counted
across connections and held until storage, a duplicate answer or rejection, even
if the carrying connection is replaced.

The actual paid bytes are debited in the same durable transaction as the
duplicate check, envelope and receipt. Concurrent identical deposits produce one
stored envelope and one debit. Rejected deposits are neither stored nor debited.
Stored deposits are never refunded, including when a receipt is lost: the
identical retry returns the stored receipt without another debit.

Deposits already in flight may take a balance below zero. The four per-key slots
apply even when handlers from a replaced connection are still running. Each
request is at most 64 KiB and the boxed receipt is 176 bytes, so the balance
stays above −4 × (64 KiB + 176 bytes). A balance below the next deposit's bytes
admits no new paid deposit; a later credit repays the debt. Pushes are not
charged. A balance is spent only at the relay that credited it.

### Settlement

Keep credited and pending channels durable across restarts. Call
`CloseConditional(channel_key)` under the channel lock and retry failures. Its
result is handled as follows:

- `ErrNoResolveExists` or virtual channel not existing: drop that channel's
  records because no state remains to settle. Credited states retain their
  `LastKnownResolve` in TPN, so this cleanup cannot credit one twice; a state
  replayed after metadata removal fails the new-channel checks.
- An error wrapping `ErrNotActive`: stop close attempts and retain records;
  TPN handles settlement after the base channel leaves `Active`.
- Other failures remain eligible for retry. A successful call alone is not
  proof of collection.

Settlement is triggered when:

- a credited state has `final = true`;
- remaining capacity is below the current tier's `price_nanoton`, or that
  tier is no longer offered, for a credited channel;
- a periodic sweep finds fewer than 300 seconds before the safe deadline
  for a credited or pending channel;
- a startup scan of stored credited and pending channels finds any of these
  conditions, including stored final flags.

## 6. Wire limits and errors

### Limits

| Item | Limit |
| --- | ---: |
| Room / author name | 64 UTF-8 bytes |
| Description | 512 UTF-8 bytes |
| Author domain | 126 bytes |
| Public message / DM plaintext | 2048 / 1400 UTF-8 bytes |
| Initial admins / admins / moderators / pins | 32 / 64 / 256 / 100 |
| Banned identities | 256 |
| Query page | 1–256 items; zero selects 100 |
| Batch | 16 queries / 8064 bytes |
| QUIC request or message payload | 64 KiB |
| QUIC answer object, including framing | 4 MiB |
| Incoming QUIC streams per peer | 4 |
| Complete boxed broadcast wrapper / freshness | 4096 bytes / ±60 seconds |
| Live proposal timestamp and DM deposit `created_at` skew | ±300 seconds |
| Author nonce retention | 24 hours |
| Relays per DM | At most 5 (target 3) |
| DM size, retention, rate, per-recipient quota | Defined by each relay, within the protocol maxima above |
| Paid tier limits and prices | Defined by each relay |
| Paid deposits in flight per client key / overdraft per prepaid balance | 4 / below 4 × (64 KiB + 176 bytes) |
| Paid channel: safe-deadline margin for a new state and for the settlement sweep | 300 seconds |
| Room cards per answer / inbox ack IDs | 1–256, zero selects 100 / at most 256 |
| Relay card address list | 128 serialized bytes |
| Outstanding inbox challenges per connection | 4 |
| Inbox push subscriptions / outbound queue (pushes and broadcasts) per connection | 1 / 32 slots |
| Local relay ban | 60–3600 seconds, ×1.5 per offence, ÷1.5 per valid answer; 4096 entries |

Rate limits are implementation policy, not exemptions from validation.
Relay-defined limits are advertised in relay cards and never exceed the protocol
maxima in this table.

### Wire rejection codes

| Wire rejection code | Meaning |
| --- | --- |
| 1 | Malformed request |
| 2 | Wrong room |
| 3 | Timestamp outside the live window |
| 4 | Reused nonce |
| 5 | Invalid author signature |
| 6 | Permission denied |
| 7 | Unknown message |
| 8 | Role conflict |
| 9 | Limit exceeded |
| 10 | Persistence failure |
| 11 | Unsupported event |
| 12 | Sequencer unavailable |
| 13 | Replica not ready |
| 14 | Invalid canonical state |
| 15 | Invalid or unverifiable identity domain |
| 16 | Relay full or quota exceeded |
| 17 | Insufficient prepaid balance, service not covered by the tier, or payment not verified |
| 18 | Inbox authentication failed |
| 19 | Overlay not served by this node |

Unknown rejection codes are protocol errors.

## 7. Security

Signatures authenticate the signed objects. Replay and state comparison establish the consistency of the history a reader has observed. These checks cannot establish global freshness, prevent censorship or detect every case of a sequencer signing different histories for different readers. Reject invalid signatures, identities, chain links and state transitions. Keep the room private key on the authoritative sequencer.

A signed relay card authenticates its key. A relay can still drop messages. Public overlays have no Sybil resistance: an attacker can generate keys that rank highly for an inbox or occupy its DHT slots. Including a relay the sender already uses reduces that risk. The inbox DHT record reveals that an inbox holds messages, but does not identify their sender.

### DNS resolver trust

The reference client and server use configured TON liteservers. The default SDK policy checks account-state proofs without anchoring the full masterchain proof chain. The liteserver computes the DNS getter remotely. Alias resolution therefore depends on that server and its configuration. Messenger signatures authenticate the resolved key. A historical domain claim records what the sequencer accepted at the time.

### Exclusions

The protocol does not provide consensus, sequencer election, handover, key rotation, protection against a malicious or compromised sequencer, private rooms, media, message editing or deletion, forward secrecy, sender anonymity from relays, multi-device identity, identity backup, post-quantum cryptography or multi-hop tunnels. Rooms require a sequencer.

Reject volatile rooms, name-derived overlays, V1 community objects, wallet attribution and device binding. There is no transport-level session challenge; inbox access uses its own [challenge](#fetch-an-inbox). There is no automatic migration from volatile rooms.

## 8. TL encoding

Use [protocol.tl](protocol.tl) with the standard TON definitions for `PublicKey`,
`overlay.Certificate` and `adnl.addressList`. Objects use boxed TON TL. Closed
types MUST reject unknown constructors. Decoders MUST reject trailing bytes.
Suffixes such as V1, V2 and V3 are part of constructor names. The wire version
is reported by [capabilities](#capabilities).

For relay cards, room cards, DM envelopes, receipts, inbox proofs and room
state, the signature is `Ed25519(signer, H(TL(X.toSign)))`. Broadcast wrappers
use the [broadcast signature](#broadcasts).

The `roomStateV2` constructors apply only to local migration. Current-state
responses carry `roomStateV3`, including responses to `getRoomStateV2`.

## 9. Reference-client API

The standalone client manages keys, connections, verification and local state. Its terminal UI and CLI use the same engine. Applications can access the engine through JSON-RPC.

### JSON-RPC transport

`tonnet-messenger run --stdio` exposes newline-delimited JSON-RPC 2.0:

- stdin/stdout contain one UTF-8 JSON message per line; stderr contains logs.
- EOF, interruption and broken stdio terminate the session cleanly.
- Keys/hashes are base64url; sequence numbers and message IDs are decimal strings.
- Timestamps are Unix-second JSON numbers.
- Each line, including the newline, is at most 64 KiB.
- Private keys and raw TL, DHT or QUIC operations are never exposed.

```json
{"jsonrpc":"2.0","id":1,"method":"room.join","params":{"reference":"community.ton"}}
```

### Methods

Optional parameters are marked `?`; no-argument methods accept an empty object.

| Method | Parameters | Result |
| --- | --- | --- |
| `client.info` | — | Version, protocol, transports, identity |
| `identity.get` | — | Identity |
| `identity.setName` | `name` | Identity |
| `identity.prepareDomainLink` | `domain` | `Domain, Category, Key, Owner, TxURL` |
| `identity.confirmDomainLink` | `domain` | Verified identity |
| `identity.clearDomain` | — | Identity |
| `identity.reset` | `expected_key` | New identity |
| `room.resolve` | `reference` | `room` |
| `room.list` | — | `rooms` |
| `room.join` | `reference, bootstrap?` | `room, state, connection, presence, timeline` |
| `room.leave` | `reference` | `left` |
| `room.getState` | `room` | Verified state |
| `room.getPending` | `room` | `pending` (operation or `null`) |
| `room.retryPending` | `room, event_id` | Original committed event |
| `room.discardPending` | `room, event_id` | `discarded` |
| `room.getTimeline` | `room, before_seqno?, limit?` | `items, has_more` |
| `room.sendMessage` | `room, text` | Committed event |
| `room.setMetadata` | `room, name, description` | Committed event |
| `room.setWritePolicy` | `room, policy` (`everyone` or `admins`) | Committed event |
| `room.pin` / `room.unpin` | `room, message_id` | Committed event |
| `room.grantModerator` / `room.revokeModerator` | `room, identity_key` | Committed event |
| `room.ban` / `room.unban` | `room, identity_key` | Committed event |
| `dm.send` | `recipient, text` | DM with `status` and `receipts` |

`reference` accepts a canonical room key or a `.ton` / `.t.me` alias; `room` is
the canonical key. `recipient` accepts an identity key or alias. `bootstrap` is
an optional node ADNL ID, not a replacement for the room key. Admin grants
remain operator-only and are not part of the client API.

`client.info` reports the software release in `version`, plus `protocol:
"0.5.0"`, `transport: "stdio-jsonrpc"` and `room_transport: "ton-quic"`.

### Shared JSON objects

All fields are required unless marked `?`.

| Object | Fields |
| --- | --- |
| Identity | `key, name, domain?` |
| State | `room, name, description, write_policy, admins[], moderators[], pinned_messages[], revision_seqno, latest_seqno`, plus `banned[]` from `roomStateV3` |
| Connection | `node_role` (`sequencer` or `relay`, derived from the authenticated key; `relay` denotes a room replica here) |
| Presence | `room, online_users` |
| Timeline | `items[]` (events), `has_more` |
| Room list entry | `room, reference, name, connected` |
| Event | `room, event_id, seqno, message_id, committed_at, actor, kind`, plus the fields below |
| DM | `id, peer_key, text, timestamp, direction, author_name, domain?`, plus `status, receipts` for a sent DM |
| Pending operation | `room, event_id, status` (`uncertain` or `committed`), `timestamp, event` (proposal preview, not a committed event) |

Event `actor` contains `key, name, domain` (empty when absent). Message events
add `text`; pin/unpin add `target_message_id`; metadata adds `name,
description`; write-policy adds `write_policy`; role and ban events add
`subject_key`. Role kinds are `admin-grant`, `admin-revoke`, `moderator-grant`,
`moderator-revoke`; ban kinds are `ban` and `unban`. Pending previews contain
`actor, kind` and the corresponding event fields, but no sequence numbers,
commit time, room or event ID (the latter two are on the pending object). They
do not prove that a message was committed.

### Notifications

| Notification | Payload |
| --- | --- |
| `client.ready` | `identity` |
| `identity.changed` | Identity |
| `room.connection` | `room, status` and connected state/connection/presence, reconnect attempt or error details |
| `room.state` | Verified State |
| `room.presence` | Presence (unsigned, node-local) |
| `room.event` | Event |
| `dm.message` | DM fields `id, peer_key, text, timestamp, direction, author_name, domain?`. No room field. |

For room connections the JSON value `sequencer` corresponds to TL role 1. JSON `relay` corresponds to TL role 2 and denotes a room replica.

### Direct messages in the API

While running, the client fetches its inboxes and maintains push subscriptions. `direction` is `sent` or `received`. A sent DM includes `status: "stored"` and the keys of relays whose receipts were verified. This status confirms deposit only. The optional outgoing domain is the recipient alias used for resolution. The incoming domain is the signed sender alias, shown only after verification.

Without a valid receipt, return the first rejection in [relay selection order](#send-a-dm), using the [wire-to-API mapping](#api-errors). If no relay was reachable, return local `ROOM_UNAVAILABLE` (−32003).

### Identity and local state

Each state directory holds one private `identity.key` and a versioned SQLite cache. Sessions reconnect saved rooms and persist verified events before notifying consumers. Consumers MUST keep reading notifications while operations are in progress. `room.leave` removes membership and cached history. Navigation between screens need not leave the room.

Reset creates a new identity. Roles do not transfer. Clear the linked domain, preserve the display name and public-room cache, then reconnect using the new key.

### Pending room operations

Before transmitting a canonical proposal, durably journal it with its identity and pinned genesis. Allow at most one unacknowledged operation per room. DMs use relay receipts separately.

| Submission outcome | Journal action |
| --- | --- |
| Verified matching commit | Atomically record a `committed` receipt. Retain it until the caller retrieves success or explicitly discards tracking. |
| Known rejection other than codes 10, 12 and 14 on the first attempt directly against the authenticated sequencer | Clear the journal and return the mapped error. |
| Code 10, 12 or 14, timeout, broken connection, untrustworthy reply, rejection from a replica or rejection after an uncertain attempt | Keep tracking. A later rejection cannot disprove a prior commit. Replica rejections lack a sequencer signature. |

The same rule applies to `overlayRejectedV1` codes 1 and 19. A replica may forward a submission before returning a wrapper rejection. On a relayed or later attempt the result is `SEND_UNCERTAIN`. Unknown rejection codes are protocol errors.

Retries reuse the original proposal, nonce, timestamp and signature. The same event body retries the pending proposal; another body is blocked. Reconnection reconciles verified history and never retransmits automatically.

`retryPending` requires a connected room and matching event ID. Never refresh an expired timestamp: the sequencer can still return a durable duplicate; otherwise the operation remains uncertain. `discardPending` requires the matching ID and stops tracking without cancelling a possible commit. Before room leave or identity reset, resolve or explicitly discard pending tracking. A successful call acknowledges the journal. If a consumer loses its JSON-RPC response it has no exactly-once delivery guarantee.

### Timeline pagination

Timeline pages are in ascending display order. To load older events, pass the
first item's `seqno` as `before_seqno`. Join/timeline responses may return fewer
items to satisfy the line limit; they then set `has_more=true`. Pagination MUST
remain gap-free and duplicate-free.

### API errors

JSON-RPC errors use `error.code`, `error.message` and symbolic
`error.data.code`. Wire rejection codes are a separate namespace. Clients
MUST distinguish a confirmed rejection from an uncertain send outcome; a timeout
is not proof that nothing was committed.

Operation errors include `data.room`, `data.event_id` and `data.outcome`
(`unknown`, or `committed` when a confirmed receipt blocks a new operation):
`SEND_UNCERTAIN` (-32032), `PENDING_OPERATION` (-32033) and `PROTOCOL_ERROR`
(-32034). A protocol error without an associated submission has no operation
metadata. Other symbolic errors include `INVALID_ARGUMENT`, `NOT_CONNECTED`,
`ROOM_UNAVAILABLE`, `TIMEOUT`, `SEQUENCER_UNAVAILABLE`, `CLOCK_SKEW`,
`PERMISSION_DENIED`, `INVALID_IDENTITY_DOMAIN`, `UNKNOWN_MESSAGE`,
`ROLE_CONFLICT`, `LIMIT_EXCEEDED` and `ROOM_REJECTED`; unclassified local
failures use `OPERATION_FAILED`.

Wire codes 1–19 map to numeric `-32010 − code` (-32011 through -32029). Their
symbolic classes are:

| Wire code | Symbolic class |
| --- | --- |
| 6, 18 | `PERMISSION_DENIED` |
| 7 | `UNKNOWN_MESSAGE` |
| 8 | `ROLE_CONFLICT` |
| 9, 16, 17 | `LIMIT_EXCEEDED` |
| 12 | `SEQUENCER_UNAVAILABLE` |
| 15 | `INVALID_IDENTITY_DOMAIN` |
| 19 | `ROOM_UNAVAILABLE` |
| Other known wire codes | `ROOM_REJECTED` |

The numeric code identifies the wire rejection; the symbol is a class. For
example `SEQUENCER_UNAVAILABLE` is -32022 for wire code 12 and -32030 for the
local failure. Unknown wire codes, including those above 19, are
`PROTOCOL_ERROR`.

// Tonnet Messenger wire protocol 0.5.
// Uses standard TON TL types, including PublicKey, overlay.Certificate and adnl.addressList.

// Room history and state

tonnet.roomWritePolicyV1 anyone_can_write:Bool = tonnet.RoomWritePolicy;

tonnet.roomGenesisV2 room_key:int256 node_key:int256 created_at:long
    name:string description:string write_policy:tonnet.RoomWritePolicy
    initial_admins:(vector int256) signature:bytes = tonnet.RoomGenesis;
tonnet.roomGenesisV2.toSign room_key:int256 node_key:int256 created_at:long
    name:string description:string write_policy:tonnet.RoomWritePolicy
    initial_admins:(vector int256) = tonnet.RoomGenesisToSign;

tonnet.eventMessageV2 text:string = tonnet.EventBody;
tonnet.eventPinV2 message_id:long = tonnet.EventBody;
tonnet.eventUnpinV2 message_id:long = tonnet.EventBody;
tonnet.eventMetadataV2 name:string description:string = tonnet.EventBody;
tonnet.eventAdminGrantV2 subject_key:int256 = tonnet.EventBody;
tonnet.eventAdminRevokeV2 subject_key:int256 = tonnet.EventBody;
tonnet.eventModeratorGrantV2 subject_key:int256 = tonnet.EventBody;
tonnet.eventModeratorRevokeV2 subject_key:int256 = tonnet.EventBody;
tonnet.eventWritePolicyV2 anyone_can_write:Bool = tonnet.EventBody;

tonnet.eventBanV1 subject_key:int256 = tonnet.EventBody;
tonnet.eventUnbanV1 subject_key:int256 = tonnet.EventBody;

tonnet.eventProposalV2 room_id:int256 author_key:int256 author_name:string
    author_domain:string nonce:int256 timestamp:long body:tonnet.EventBody
    signature:bytes = tonnet.EventProposal;
tonnet.eventProposalV2.toSign room_id:int256 node_key:int256
    author_key:int256 author_name:string author_domain:string nonce:int256
    timestamp:long body_hash:int256 = tonnet.EventProposalToSign;

tonnet.committedEventV2 seqno:long message_id:long previous_hash:int256
    proposal:tonnet.EventProposal committed_at:long signature:bytes
    = tonnet.CommittedEvent;
tonnet.committedEventV2.toSign seqno:long message_id:long
    previous_hash:int256 proposal_hash:int256 committed_at:long
    = tonnet.CommittedEventToSign;

tonnet.roomStateV3 room_id:int256 revision_seqno:long revision_hash:int256
    name:string description:string write_policy:tonnet.RoomWritePolicy
    admins:(vector int256) moderators:(vector int256)
    pinned_messages:(vector long) banned:(vector int256) signature:bytes
    = tonnet.RoomState;
tonnet.roomStateV3.toSign room_id:int256 revision_seqno:long
    revision_hash:int256 name:string description:string
    write_policy:tonnet.RoomWritePolicy admins:(vector int256)
    moderators:(vector int256) pinned_messages:(vector long)
    banned:(vector int256) = tonnet.RoomStateToSign;

tonnet.roomStatsV2 online_users:int replica_seqno:long replica_hash:int256
    node_role:int ready:Bool = tonnet.RoomStats;
tonnet.roomStateResultV2 state:tonnet.RoomState stats:tonnet.RoomStats
    = tonnet.RoomStateResult;

// Room requests

tonnet.submitEventV2 proposal:tonnet.EventProposal = tonnet.SubmitResult;
tonnet.submitAcceptedV2 event:tonnet.CommittedEvent = tonnet.SubmitResult;
tonnet.submitDuplicateV2 event:tonnet.CommittedEvent = tonnet.SubmitResult;
tonnet.submitRejectedV2 code:int message:string = tonnet.SubmitResult;

tonnet.getRoomGenesisV2 = tonnet.RoomGenesis;
tonnet.getRoomStateV2 = tonnet.RoomStateResult;
tonnet.getEventsV2 after_seqno:long limit:int = tonnet.EventList;
tonnet.eventListV2 events:(vector tonnet.CommittedEvent) has_more:Bool
    = tonnet.EventList;
tonnet.getMessagesRecentV2 limit:int = tonnet.MessageList;
tonnet.getMessagesBeforeV2 message_id:long limit:int = tonnet.MessageList;
tonnet.messageListV2 messages:(vector tonnet.CommittedEvent) has_more:Bool
    = tonnet.MessageList;

tonnet.batchV2 queries:(vector bytes) = tonnet.BatchResult;
tonnet.batchItemV2 code:int data:bytes = tonnet.BatchItem;
tonnet.batchResultV2 items:(vector tonnet.BatchItem) = tonnet.BatchResult;

// Broadcasts and time query

tonnet.broadcast src:PublicKey certificate:overlay.Certificate flags:int
    data:bytes date:int signature:bytes = tonnet.Broadcast;
tonnet.broadcast.id src:int256 data_hash:int256 flags:int = tonnet.broadcast.Id;
tonnet.broadcast.toSign hash:int256 date:int = tonnet.broadcast.ToSign;
tonnet.getTime = tonnet.Time;
tonnet.time now:int = tonnet.Time;

// Discovery and transport objects

tonnet.relayOfferV1 tier:int services:int max_object_bytes:int
    retention_seconds:int requests_per_minute:int inbox_quota_bytes:long
    price_nanoton:long unit_bytes:long = tonnet.RelayOffer;
tonnet.relayCardV1 relay_key:int256 addrs:adnl.addressList services:int
    payment_key:int256 offers:(vector tonnet.RelayOffer) version:int
    signature:bytes = tonnet.RelayCard;
tonnet.relayCardV1.toSign relay_key:int256 addrs:adnl.addressList
    services:int payment_key:int256 offers:(vector tonnet.RelayOffer)
    version:int = tonnet.RelayCardToSign;
tonnet.roomCardV1 room_key:int256 node_key:int256 alias:string name:string
    description:string version:int signature:bytes = tonnet.RoomCard;
tonnet.roomCardV1.toSign room_key:int256 node_key:int256 alias:string
    name:string description:string version:int = tonnet.RoomCardToSign;

tonnet.getRelayCardV1 = tonnet.RelayCard;
tonnet.getRoomCardsV1 limit:int = tonnet.RoomCardList;
tonnet.roomCardListV1 cards:(vector tonnet.RoomCard) = tonnet.RoomCardList;

tonnet.overlayQueryV1 overlay:int256 tier:int query:bytes = Object;
tonnet.overlayRejectedV1 code:int message:string = Object;

tonnet.getCapabilities = tonnet.Capabilities;
tonnet.capabilities version_major:int version_minor:int flags:int
    = tonnet.Capabilities;

// Direct messages and inboxes

tonnet.directMessageV3 from_key:int256 to_key:int256 author_name:string
    author_domain:string created_at:long expire_at:long ciphertext:bytes
    signature:bytes = tonnet.DirectMessage;
tonnet.directMessageV3.toSign from_key:int256 to_key:int256
    author_name:string author_domain:string created_at:long expire_at:long
    ciphertext:bytes = tonnet.DirectMessageToSign;
tonnet.inboxDepositV1 message:tonnet.DirectMessage tier:int
    = tonnet.DepositResult;
tonnet.inboxReceiptV1 relay_key:int256 dm_id:int256 inbox_id:int256
    expire_at:long signature:bytes = tonnet.DepositResult;
tonnet.inboxReceiptV1.toSign relay_key:int256 dm_id:int256 inbox_id:int256
    expire_at:long = tonnet.InboxReceiptToSign;
tonnet.inboxRejectedV1 code:int message:string = tonnet.DepositResult;

tonnet.getInboxChallengeV1 inbox_id:int256 = tonnet.InboxChallenge;
tonnet.inboxChallengeV1 nonce:int256 expire_at:long = tonnet.InboxChallenge;
tonnet.inboxChallengeRejectedV1 code:int message:string
    = tonnet.InboxChallenge;
tonnet.inboxAuthV1 recipient_key:int256 nonce:int256 signature:bytes
    = tonnet.InboxAuth;
tonnet.inboxAuthV1.toSign relay_key:int256 inbox_id:int256 nonce:int256
    expire_at:long = tonnet.InboxAuthToSign;
tonnet.getInboxV1 auth:tonnet.InboxAuth after:long limit:int
    = tonnet.InboxPage;
tonnet.inboxPageV1 messages:(vector tonnet.DirectMessage) has_more:Bool
    last_seqno:long = tonnet.InboxPage;
tonnet.inboxPageRejectedV1 code:int message:string = tonnet.InboxPage;
tonnet.inboxAckV1 auth:tonnet.InboxAuth ids:(vector int256)
    = tonnet.InboxAck;
tonnet.inboxAckedV1 deleted:int = tonnet.InboxAck;
tonnet.inboxAckRejectedV1 code:int message:string = tonnet.InboxAck;
tonnet.inboxPushV1 seqno:long message:tonnet.DirectMessage
    = tonnet.InboxPush;

// Relay payments

tonnet.relayPaymentV1 tier:int channel_key:int256 state:bytes final:Bool
    = tonnet.RelayPaymentResult;
tonnet.relayBalanceV1 tier:int balance_bytes:long = tonnet.RelayPaymentResult;
tonnet.relayPaymentRejectedV1 code:int message:string
    = tonnet.RelayPaymentResult;

// Local migration only
// Current room-state responses use roomStateV3, including for getRoomStateV2.

tonnet.roomStateV2 room_id:int256 revision_seqno:long revision_hash:int256
    name:string description:string write_policy:tonnet.RoomWritePolicy
    admins:(vector int256) moderators:(vector int256)
    pinned_messages:(vector long) signature:bytes = tonnet.RoomState;
tonnet.roomStateV2.toSign room_id:int256 revision_seqno:long
    revision_hash:int256 name:string description:string
    write_policy:tonnet.RoomWritePolicy admins:(vector int256)
    moderators:(vector int256) pinned_messages:(vector long)
    = tonnet.RoomStateToSign;

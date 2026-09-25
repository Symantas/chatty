# Message Deletion / Truncation Detection and Transcript Consistency

## How do Signal, MLS, Matrix, OTR and others detect gaps and reordering?

### Takeaway
Every mainstream protocol detects gaps *only in the middle* of a sender's stream, using a per-sender counter (Signal N/PN, MLS "generation", Megolm message_index, OTRv4 j/pn). None of them, at the crypto layer, detects the relay silently withholding the *last* messages ("tail truncation"). MLS's transcript hash covers only handshake (Commit/Proposal) messages, not application messages. Matrix's event DAG (prev_events) is signed by servers, not by E2EE clients, so it gives no integrity against a malicious homeserver. The closest precedent for Chatty's forced re-key problem is TLS 1.3. It explicitly requires the old-key KeyUpdate to be received before accepting new-key data, "to avoid truncation".

### Cited Findings
**Signal Double Ratchet**
- Each header carries "the message's number in the sending chain (N=0,1,2,…) and the length (number of message keys) in the previous sending chain (PN)". PN lets the receiver work out which messages from the previous chain it never got, even after a DH ratchet step, and store their keys as skipped. — [Signal Double Ratchet spec §2.6](https://signal.org/docs/specifications/doubleratchet/)
- MAX_SKIP "should be set high enough to tolerate routine lost or delayed messages, but low enough that a malicious sender can't trigger excessive recipient computation". The spec also recommends per-session limits on stored skipped keys (e.g. 1000) and deleting them after a set interval or number of events. — [Signal Double Ratchet spec §8.4](https://signal.org/docs/specifications/doubleratchet/)
- The ratchet's design goal is *dropped-message resilience*: it tolerates gaps rather than rejecting them. It surfaces no "gap" signal to the user. Detection is left to the application. — same source (inference from the design; the spec says nothing about user-visible warnings)

**Empirical attacks on Signal (1:1)**
- Schliep, Kariniemi & Hopper (WPES 2017) showed a corrupt server or MITM on the recipient's link could "undetectably re-order and drop messages". The server generated the delivery receipt, so the adversary could return an empty message list to Bob and ack on his behalf. Alice then sees "delivered" while Bob never got the message. — [Is Bob Sending Mixed Signals? (WPES'17)](https://www-users.cse.umn.edu/~hoppernj/mixed_signals_wpes17.pdf)
- Their mitigations: "Receipts of messages should be end-to-end authenticated and include enough information for the sender to verify in-order delivery". Receipts "should be generated on the receiving device and authenticated in the same manner as encrypted messages". They also say the sequence number should be used to guarantee in-order delivery. — [same](https://www-users.cse.umn.edu/~hoppernj/mixed_signals_wpes17.pdf)

**MLS (RFC 9420 / RFC 9750)**
- The confirmation tag is MAC(confirmation_key, confirmed_transcript_hash). It "confirms that the members of the group have arrived at the same state of the group". — [RFC 9420 §6.1](https://www.rfc-editor.org/rfc/rfc9420.html)
- The confirmed transcript hash covers handshake messages (Proposals/Commits) across epochs. It does not cover application messages. — [RFC 9420 §8.2](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.2)
- Gegenhuber et al. (USENIX Security 2026) state that MLS's transcript consistency "applies exclusively to the handshake protocol and thus to group state rather than application messages". They add that MLS "deliberately leaves TC for application messages to the application layer". — [Send and Pretend, USENIX Sec '26](https://www.usenix.org/system/files/usenixsecurity26-gegenhuber.pdf)
- Each application message uses a per-sender ratchet. RFC 9750 says "Each encrypted MLS message carries a per-sender incrementing 'generation' number. If a group member observes a gap in the generation sequence for a sender, then they know that they have missed a message". MLS also "provides a facility for group members to send authenticated acknowledgments of application messages received within a group". — [RFC 9750 §8.1.4](https://www.rfc-editor.org/rfc/rfc9750.html)
- RFC 9750 says a malicious DS "could also reorder messages or provide an inconsistent view to different users" and "can simply refuse to relay messages". It also says "A DS can cause a partition in the group by partitioning key exchange messages; this can be detected only by out-of-band comparison". MLS "does not require the DS to deliver messages in any particular order", except that Proposals must precede the Commit that references them and there must be one Commit per epoch. — [RFC 9750 §5.2, §8.1.4](https://www.rfc-editor.org/rfc/rfc9750.html)

**Matrix**
- `prev_events` "identifies the 'parents' of the event, and thus establishes a partial ordering". Missing events are fetched with `/get_missing_events` (a breadth-first walk over prev_events) or `/backfill`. — [Matrix Server-Server API](https://spec.matrix.org/v1.15/server-server-api/)
- PDUs "are signed using the originating server's private key". The DAG therefore gives integrity between servers, not end-to-end integrity against your own homeserver. — [Matrix Server-Server API](https://spec.matrix.org/v1.15/server-server-api/)
- Megolm clients remember message_index per session and reject a duplicate index as a replay. The index increases per message, so gaps are visible, but only relative to later messages. — [Matrix Megolm spec](https://spec.matrix.org/unstable/olm-megolm/megolm/); [Matrix E2EE implementation guide](https://matrix.org/docs/matrix-concepts/end-to-end-encryption/)

**OTR / OTRv4**
- OTRv4 supports "out-of-order delivery of messages. Some messages may not be delivered." It keeps `skipped_MKenc` indexed by ratchet key and message number `j`, a `max_skip`, and `pn` ("the number of messages in the previous DH ratchet"). This is the same idea as Signal's PN. — [OTRv4 spec](https://raw.githubusercontent.com/otrv4/otrv4/master/otrv4.md)
- OTR's "disconnected" TLV (type 1) is sent "just before" discarding session keys. It is a key-hygiene message, not a transcript-completeness check. It does not prevent truncation. — [OTRv4 spec](https://raw.githubusercontent.com/otrv4/otrv4/master/otrv4.md)

**TLS 1.3 (closest analog for re-key truncation)**
- "both sides MUST enforce that a KeyUpdate with the old key is received before accepting any messages encrypted with the new key. Failure to do so may allow message truncation attacks." — [RFC 8446 §4.6.3](https://www.rfc-editor.org/rfc/rfc8446.txt)
- "The client and the server must share knowledge that the connection is ending in order to avoid a truncation attack". A `close_notify` alert says "the sender will not send any more messages on this connection". — [RFC 8446 §6.1](https://www.rfc-editor.org/rfc/rfc8446.txt)

**Unger et al. SoK on hash-chain ratchets**
- With a plain KDF chain, "Speaker consistency is partially obtained since messages cannot be surreptitiously dropped by an adversary without also dropping all future messages". This protection ends as soon as the protocol stores skipped keys for out-of-order resilience. — [SoK: Secure Messaging, IEEE S&P 2015](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)

### Inferences
- Chatty's per-direction counter plus its skipped-counter warning is at parity with Signal, MLS, Megolm and OTR for mid-stream gaps. The gap it has is also shared with all of them: a message that is never followed by another cannot be missed.
- If Chatty's forced re-key starts new chains at counter 0 and carries nothing from the old chain, messages at the end of the old session are unrecoverable and undetectable. Sending a PN-style "previous session final count" in the first new-session message closes that hole. The TLS KeyUpdate rule is the strict variant: refuse the new key until the old-key "final" marker has arrived.

### Gaps
- I could not confirm from a primary Signal source whether today's Signal delivery/read receipts are end-to-end encrypted, device-generated messages. The 2017 paper describes server-generated receipts. Signal has changed a lot since then.
- I found no primary-spec text on how WhatsApp or Signal surface "missing message" gaps in the UI.

## Receipts, heartbeats, hash chains and "last seen counter" acks: do they close tail truncation, and what do they cost?

### Takeaway
Tail truncation can only be detected if the *receiver* learns authenticated information about what was sent *after* the last message it received, or the *sender* learns authenticated information about what was received. Three options do this:
- E2E-authenticated acks ("I have received up to N / hash H"), which the sender checks.
- Authenticated sender heartbeats or "close" markers carrying the current count, which the receiver checks. This is the analog of TLS close_notify.
- Piggybacking the peer's last-received counter or hash on every outgoing message.

A hash chain alone gives causal/order integrity but does not detect a missing tail. Every option adds traffic, and acks and heartbeats leak timing and online status to the relay.

### Cited Findings
- Server-generated receipts can be forged by the server to hide drops. Receipts must be device-generated and E2E-authenticated, and must carry enough information "to verify in-order delivery". — [Schliep et al., WPES'17](https://www-users.cse.umn.edu/~hoppernj/mixed_signals_wpes17.pdf)
- MLS offers authenticated acknowledgments of application messages as its tool against DS message suppression. — [RFC 9750 §8.1.4](https://www.rfc-editor.org/rfc/rfc9750.html)
- OldBlue and the hash-chained TextSecure group variant use this construction: "messages include a list of identifiers of messages that causally precede them". Here "Message identifiers are hashes of the sender, the list of preceding identifiers, and the message contents". In OldBlue, "When a message has been lost, the client continuously issues resend requests". — [Unger et al. SoK §V](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)
- Schliep et al. propose for groups: "Each group message should include a reference to the most recently received message. This reference could be a hash of the most recently received message… The digest can be verified to exist in the transcript before the new message is displayed." — [WPES'17](https://www-users.cse.umn.edu/~hoppernj/mixed_signals_wpes17.pdf)
- mpOTR compares hashes of every participant's received messages only once, at the end. The SoK criticises this: the check "does not work if a network adversary disconnects users from the conversation before the consistency check can be completed". Users then learn only "that something went wrong", and "it is unclear how users should respond". — [SoK](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)
- KleeQ seals messages into blocks "having the property that no messages could possibly be missing". It rekeys from the previous keys plus the block contents. "Speaker consistency is not guaranteed until the messages have been sealed in a block." — [SoK](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)
- TLS's answer to tail truncation is an explicit authenticated end marker (close_notify). Data received without one may be truncated. — [RFC 8446 §6.1](https://www.rfc-editor.org/rfc/rfc8446.txt)
- Rösler, Mainka & Schwenk (EuroS&P 2018) formalised "traceable delivery", which lets a sender detect whether a sent message was received. Their model assumed honest group members. — [More is Less (ePrint 2017/713)](https://eprint.iacr.org/2017/713); characterised in [Gegenhuber et al.](https://www.usenix.org/system/files/usenixsecurity26-gegenhuber.pdf)
- Receipts leak metadata: Schliep et al. note that server-visible receipts reveal when messages are read or delivered (their §5, traffic analysis). — [WPES'17](https://www-users.cse.umn.edu/~hoppernj/mixed_signals_wpes17.pdf)

### Inferences
Trade-offs of each mechanism:
- **Hash-chain (prev-hash in each message).** Detects reordering, deletion in the middle, and splicing between sessions, all authenticated. On its own it does not detect a missing tail, because the missing messages have no successor. Cost is about 32 bytes per message and no extra traffic.
- **Piggybacked "last received N/hash" in every outgoing message.** The sender learns when the peer is missing its tail, but only once the peer replies. Cost is a few bytes and no extra messages. This is the cheapest ack.
- **Explicit E2E acks.** These are encrypted ratchet messages of the form "received up to N", each sent immediately or batched. The sender can show a "not delivered" state after a timeout. The relay learns online/read timing (the same metadata as delivery receipts), and traffic roughly doubles for 1:1 chats. Acks must be padded to the same size as normal messages or the relay can tell them apart.
- **Sender heartbeat or "sent-count" beacon.** Periodic, or sent on pause, idle or exit, it carries "my send counter is N". The receiver detects a missing tail if the beacon arrives. The relay can drop beacons too, so this needs a liveness rule: after T seconds with no beacon, warn that the peer's status is unknown. It cannot tell "relay blocking" apart from "peer offline". Regular heartbeats also reveal presence unless sent on a fixed schedule.
- **Fundamental limit.** A relay that drops *everything* from a point onward can only be detected by timeout or out-of-band. A timeout produces an "unknown" state, never a proof. This is the same partition limit RFC 9750 describes.

### Gaps
- I found no measured bandwidth or battery figures for E2E acks in deployed messengers.

## Group transcript consistency research (Unger SoK, causality, fork consistency, MLS guarantees)

### Takeaway
The SoK (2015) splits transcript consistency into speaker consistency, causality preservation and global transcript. It notes that pairwise-fan-out groups "inherently" lose speaker consistency and causality. That is exactly Chatty's gap 3. The 2026 USENIX paper "Send and Pretend" finds that WhatsApp, Signal, iMessage and Threema provide no group transcript consistency at all. It proposes low-cost detection plus UI warnings rather than prevention.

### Cited Findings
- SoK definitions:
  - "Speaker Consistency: All participants agree on the sequence of messages sent by each participant. A protocol might perform consistency checks on blocks of messages during the protocol, or after every message is sent."
  - "Causality Preserving: Implementations can avoid displaying a message before messages that causally precede it."
  - "Global Transcript: All participants see all messages in the same order", which implies both of the above.

  — [Unger et al., SoK: Secure Messaging, IEEE S&P 2015](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)
- Pairwise OTR links for groups: "does not preserve causality or provide speaker consistency; participants can send different messages to different people". A relay-hub design loses these properties because "they do not persist across the relay node". — [SoK](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)
- GOTR (2013) uses pairwise "consistency channels" that provide a global transcript, "but all participants are required to be online". — [SoK](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf); see also [Consistent Synchronous Group OTR (PETS'18)](https://www-users.cse.umn.edu/~hoppernj/sym_gotr_pets18.pdf)
- Gegenhuber et al. (USENIX Security 2026, arXiv 2607.27510) define two notions. Causal TC: participants "eventually agree on the same (unordered) set of messages… as well as a strict partial order". Total TC: participants agree on one ordering. They found "all services are vulnerable to message equivocation in the group setting". Threema and iMessage use pairwise E2EE, which "is inherently prone to equivocation attacks". Signal Desktop allowed quotes of messages received *after* the quoting message, which violates causality. — [Send and Pretend (USENIX Sec '26)](https://www.usenix.org/system/files/usenixsecurity26-gegenhuber.pdf); [arXiv](https://arxiv.org/abs/2607.27510)
- Their mitigations for Sender Key are:
  - Drop unsolicited 1:1 retransmissions.
  - Accept group messages only via the group broadcast.
  - "Broadcast Retry Requests", so that honest members learn of a drop or a retransmission sent to someone else.
  - Static groups, where any membership change creates a new group.
  - Server timestamps.

  They argue TC is most efficiently achieved "in a common broadcast domain with shared group keys", which is "a strong argument for group chat applications with TC to be built on top of MLS". — [Send and Pretend](https://www.usenix.org/system/files/usenixsecurity26-gegenhuber.pdf)
- They assume the server delivers honestly, since "the server already has the technical ability to arbitrarily drop messages and therefore must be trusted with respect to message delivery in any case". Their focus is malicious *members*, not a malicious relay. — [Send and Pretend](https://www.usenix.org/system/files/usenixsecurity26-gegenhuber.pdf)
- Related work that paper cites:
  - Chen & Fischlin, "Integrating Causality in Messaging Channels" (EUROCRYPT 2024). It shows that deployed messengers fail to preserve causality even in 1:1 chats and that TLS 1.3 does not guarantee it. It lists causality-preserving group messaging as open.
  - Barooti et al. (CRYPTO), active-attack detection / "history integrity" for 1:1.
  - Namavari & Ristenpart, Transcript Franking (ASIACRYPT 2025).
  - Schliep et al. 2019, order-enforcing service providers.

  — [Send and Pretend, related work](https://www.usenix.org/system/files/usenixsecurity26-gegenhuber.pdf); [Transcript Franking, arXiv 2507.19391](https://arxiv.org/pdf/2507.19391)
- The MLS architecture concedes that a DS partition "can be detected only by out-of-band comparison". — [RFC 9750](https://www.rfc-editor.org/rfc/rfc9750.html)

### Inferences
- "Fork consistency" (borrowed from untrusted-storage systems such as SUNDR) is the realistic target against a malicious relay. Once the relay shows two members different histories, it must keep them forked forever. Any later cross-reference, such as a hash of the last message seen from each member, or any out-of-band comparison, exposes the fork. Hash-chained per-sender streams plus a hash of "what I've seen from everyone" in each message give this property. I found no messenger-specific fork-consistency paper in this search, so treat this as a design inference from the cited mechanisms.
- For pairwise fan-out, the key point is that the *sender* chooses what each recipient receives. Even an honest relay cannot prevent a malicious member from equivocating. Detection needs the recipients to cross-check. A per-message group-wide digest works: the sender hashes the plaintext once and includes that same hash in every pairwise copy, and later messages from other members echo that hash.

### Gaps
- I could not access Chen & Fischlin (EUROCRYPT 2024) or Barooti et al. directly, so their precise definitions and constructions are not quoted here.

## A minimal, sound design for Chatty (pairwise fan-out, relay, counters)

### Takeaway
A small set of changes closes most of Chatty's remaining gaps. All of them go inside the AEAD-authenticated plaintext/header:
- A hash chain per direction.
- A PN-style final count at re-key.
- A piggybacked "received-up-to (N, hash)" field.
- Periodic or on-idle encrypted acks and "sent-count" beacons, with a timeout warning.
- For groups, a per-message group digest plus echoed "last seen from each member" heads.

The residual limit is that a relay which blocks everything can only be *suspected*, via a timeout, never proven. This matches RFC 9750.

### Cited Findings
- PN-at-ratchet-step lets the receiver account for messages from the previous chain. — [Signal Double Ratchet §2.6](https://signal.org/docs/specifications/doubleratchet/)
- The TLS rule of not accepting new-key traffic before the old-key KeyUpdate prevents truncation at re-key. — [RFC 8446 §4.6.3](https://www.rfc-editor.org/rfc/rfc8446.txt)
- E2E, device-generated receipts that let the sender verify in-order delivery. — [Schliep et al.](https://www-users.cse.umn.edu/~hoppernj/mixed_signals_wpes17.pdf)
- Hash of the most recently received message, included in each group message. — [Schliep et al.](https://www-users.cse.umn.edu/~hoppernj/mixed_signals_wpes17.pdf); message IDs as hashes over predecessors (OldBlue) — [SoK](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)
- Broadcast retransmission/retry events so other members can see anomalies. Warn in the UI when TC cannot be guaranteed. — [Send and Pretend](https://www.usenix.org/system/files/usenixsecurity26-gegenhuber.pdf)
- A consistency check held only at conversation end fails if the adversary disconnects users first. Checks should be incremental. — [SoK on mpOTR](https://jbonneau.com/doc/UDBFPGS15-IEEESP-secure_messaging_sok.pdf)

### Inferences (proposed design; my synthesis, not from a single source)
1. **Per-direction hash chain.** Each message's authenticated header includes `prev = H(prev_header || ciphertext)` of the sender's previous message in that direction. The chain continues across re-keys by seeding the new session with the old session's final hash. The receiver rejects or flags any message whose `prev` doesn't match what it holds. When a counter gap exists, it defers the check until the missing messages arrive. This binds order and blocks splicing between sessions.
2. **Re-key final count.** The first message of a new session carries `(prev_session_id, prev_final_counter, prev_final_hash)`, as with PN. The receiver immediately warns: "N message(s) from the previous session were never delivered". The stricter TLS option is for the sender to send an explicit "rekey/close" message under the old keys first, which the receiver requires before accepting the new session.
3. **Piggybacked acks.** Every outgoing message includes `ack = (highest contiguous counter received from peer, hash at that point)`. The sender compares this against what it sent and marks messages delivered only when acked, with the ack authenticated by the peer's ratchet. Cost is about 40 bytes per message and no extra messages.
4. **Explicit acks and idle beacons for the tail.** After receiving messages, send a padded encrypted ack if no reply goes out within a few seconds. On idle or exit, send a "sent-count N / head hash" beacon (like close_notify). If a sent message stays unacked past timeout T, show a "not confirmed delivered" state rather than a hard alert, because the peer may simply be offline. The same applies when a beacon's N exceeds what was received. Metadata cost: the relay learns receipt timing and online presence. Mitigations are to pad acks to the same size as messages, optionally batch or delay them, and let the user turn receipts off. Note that turning them off removes tail detection for the other side.
5. **Group (pairwise fan-out).**
   - Each group message carries a group id, a per-sender *group* counter (separate from the pairwise counters), and `msg_id = H(sender || group_ctr || plaintext || parents)`. The same msg_id goes into every pairwise copy.
   - `parents` holds the latest msg_id seen from each member, following OldBlue and Schliep et al. Recipients display a message only once its parents are known (causality), and otherwise request them.
   - If two copies with the same (sender, group_ctr) but different msg_id are ever seen, via a forwarded parent reference or a comparison, that is proof of equivocation.
   - A periodic "group heads" digest from each member exposes forks and dropped tails for each member.
   - Membership changes create a new group epoch whose membership hash is included in every message, following Send and Pretend's static-group rule.
6. **UI semantics.** Distinguish "gap detected (proof)" from "unconfirmed (timeout)". Provide an out-of-band "compare transcript fingerprint" (hash of the current heads) for the fully blocked case.

### Gaps
- No formal analysis of this exact combination was found. Its soundness rests on the cited building blocks.
- Real deployments' choice of timeout values and false-positive rates for "undelivered" warnings is unstudied in the sources found. Send and Pretend explicitly flags false positives from legitimate retransmissions as needing empirical study.

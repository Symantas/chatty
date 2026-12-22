# Relay-free mode: friends connect directly, over Tor

Status: **being built** (see Progress at the end). Branch `claude/exciting-goldberg-8he0ar`, after onion relays
(`chatty host --onion`) and Tor for clients (`chatty tor on`).

## The goal in one paragraph

Today one friend runs a relay, and that relay sees who talks to whom, when and how much. In relay-free
mode **every person's Chatty is its own small onion relay, an "inbox" that only its owner reads**, and
friends reach each other's inboxes through Tor. There is no third party in the middle: Bob's inbox is Bob's
own computer, so the only one who sees "Alice talks to Bob" is Bob. Tor carries the traffic, and no single Tor
node knows both ends.

## What it hides, and what it doesn't

| Who | Learns today (shared relay) | Learns in relay-free mode |
|---|---|---|
| The relay's host | who talks to whom, when, how much, everyone's online times | there is no shared relay |
| Your friend | what you send them; when you're online (on the same relay) | the same: what you send them, and when you're online |
| A stranger with your invite code | your host's home IP (unless onion relay) | whether you're online right now (they can try to connect: see "Later") |
| Your network / internet provider | that you connect to the relay's IP | that you use Tor |
| Tor nodes | (with `chatty tor on`) one end each | one end each |
| Someone watching the whole internet | timing correlation (Tor's own limit) | timing correlation (Tor's own limit) |

Not hidden, by design or by Tor's limits: that you use Tor; when you are online, from your contacts; timing,
from an adversary who watches both ends at once.

## How it works, step by step

1. **Everyone has an inbox.** Your Chatty runs the relay it already has (`server.rs`) as an onion service
   (`tor::OnionService`, from onion relays), on this computer only. Your invite carries its `.onion` address.
2. **An inbox only carries messages to and from its owner.** Bob's inbox admits Bob's contacts (the rule
   relays already use, `LiveMembers`), but a visitor may only message Bob, and Bob anyone connected. So Bob's
   inbox can never become a hub where Carol and Alice talk past Bob (which would show Bob their metadata).
   New: `RelayConfig::owner`.
3. **Whoever comes online dials.** When you start Chatty, it tries each contact's inbox (a dial that fails is
   tried again for about ten minutes: see Progress, step 5). Those online
   accept, and you are linked. Those offline will dial *you* when they start. So nobody polls, and you see a
   friend come online the moment they do.
4. **One link per pair.** If two friends start at the same moment, both dial and both succeed: the link at
   the inbox of the lower identity key is kept, the other closed (the same tie-break handshakes already use).
   Where a message to a friend goes: through your own inbox if they are there (their login there proved
   their key); else over the link you dialed to their inbox; else through your inbox anyway, which answers
   that they are offline. So during the moment both links are up each side writes through its own inbox,
   and nothing is lost; then the lower key closes the link it dialed (after a grace period for
   acknowledgements still on their way). Each side decides alone, with no message to agree.
5. **On a link, everything works as today.** A link is an ordinary Chatty connection to a relay (the
   contact's inbox, or yours, if they dialed you), so the existing `Client` runs on it unchanged: the signed
   three-message handshake, the ratchet, padding, acknowledgements, re-keys, files. Your own Chatty is logged
   in to your own inbox too (over 127.0.0.1, as a host is today), and that one connection serves every friend
   who dialed you.
6. **Groups** send one encrypted copy per member already; each copy goes over that member's link. A member
   without an inbox gets nothing, and you are told.
7. **One Tor, Chatty's own.** The Tor that runs your inbox also gives Chatty a SOCKS port for dialing, so you
   install Tor and nothing else: no system Tor, no `chatty tor on`.

### Why a forged inbox address gets an attacker nothing

An invite's address is not covered by the safety number (the key is). Suppose someone hands you a code with
Bob's real key but their own `.onion`:

1. You dial their onion. Your Chatty logs in only if the relay there calls itself by that onion's name, and
   it signs the login for that name only.
2. Every handshake signs the relay's name, and you check Bob's signature against the key you verified.
   Bob's Chatty signs only for *his* inbox, so nothing at the attacker's onion can produce a valid handshake
   from Bob, and they can't pass your login on to Bob's inbox (it is signed for the wrong name).
3. So no session starts, and nothing you write is sent: it stays "not sent yet", and you are told. The
   attacker learns that you tried to reach "Bob", and when.

The later step "signed inbox address" makes this fail at `chatty add` already, instead of at the first message.

## What changes, where

| Part | Change | Size |
|---|---|---|
| `server.rs` | `RelayConfig::owner`: route only to or from the owner; refuse anything else as undeliverable | small |
| `tor.rs` | `OnionService` also opens a SOCKS port (a free port on 127.0.0.1) and reports it | small |
| `invite.rs` | a flag in the relay part: "this is my inbox" vs "this is our relay". Old Chatty refuses the flag (it is a new invite version, `chatty2.`), never misreads it | small |
| `keystore.rs` | signed per-contact inbox addresses (`inboxes: {name: Relay}`), and the mode; added to `NEWER_FIELDS`, so an older Chatty refuses the file instead of ignoring them | small |
| `mesh.rs` (new) | the coordinator: your inbox and its onion service; one `Client` per link; dial-on-start, accept, tie-break, redial a few times after a dropped link; which link a contact's messages go over; one stream of events for the screen | **large: the core** |
| `cli.rs`, `app.rs` | `chatty direct on` (makes your inbox, as `host --onion` does) and `off`; the chat opens a mesh instead of one client; who is online, in the chat list; contacts without an inbox shown as unreachable | medium |
| docs | README section, how-it-works (protocol and threat model), handoff map | small |

`client.rs` needs no change in principle: a link *is* a client connection. That is why most of the work
is one new module, not a new protocol.

### No shared relay in relay-free mode (decided)

The mesh could hold a shared relay as one more link, and reach contacts without an inbox through it. It
will not: **in relay-free mode Chatty never uses a shared relay**, and a contact without an inbox cannot be
written to until they make one (you are told so). The reason is a downgrade: someone who can change an
invite on its way to you could strip the inbox from it, and your Chatty would quietly talk to that friend
through a relay that sees the metadata again. With one way only, there is nothing to fall back to. It is
also less code. The cost: a group moves over together, as it did from 0.2 to 0.3.

## How it will be tested

- **A stand-in Tor that knows several onions**, extending `tests/tor.rs`: its SOCKS port maps each test
  `.onion` to a local inbox, with PROXY headers. Three or four people, each with an inbox, all in one test.
- Cases: two friends chat; a third joins later and is dialed by nobody (they dial); both start at once (one
  link survives, no message lost); a dropped link is redialled; a friend restarts (fresh session, unconfirmed
  messages reported); a removed contact is disconnected from your inbox; **Carol cannot message Alice through
  Bob's inbox**; a group message reaches every member over their own link; a forged inbox address never gets a
  message delivered.
- The real `chatty` program end to end through pipes, as `tests/cli.rs` does today.
- With a real `tor` (installed in CI on Linux): the inbox's Tor starts, keeps its address, and its SOCKS port
  answers. A real chat over the Tor network can only be tried by hand, on two machines with internet.

## The order of work

1. `RelayConfig::owner` and its tests: useful on its own (a relay just for yourself).
2. Chatty's own Tor as the SOCKS port too.
3. Store and invite: inbox addresses, the mode, `chatty2.` codes.
4. The mesh, with the stand-in-Tor tests above. Most of the time goes here.
5. The chat and commands: `chatty direct on/off`, online status in the chat list.
6. Docs; then by hand, with two real machines.

## Later

- **Hide from strangers that you're online.** Anyone with your invite can try your inbox and see it answer.
  Tor's client authorization ("restricted discovery") fixes that: your inbox's descriptor can only be read by
  keys you authorised, one per contact, so to everyone else it does not exist. Chatty's own Tor makes this
  automatic (each invite carries a client-authorization key, and `chatty add` authorises it).
- **Signed inbox address.** Sign the inbox address with your identity key inside the invite, so a forged
  address is refused at `chatty add`.
- **The inbox key at rest.** Tor needs the onion key as a plain file (`relay/onion/hs_ed25519_secret_key`).
  Whoever copies it can pose as your inbox: they then see who tries to reach you, never what they send (see
  above). Encrypting it, and handing it to Tor only while Chatty runs (through Tor's control port), would
  close that.

## Decisions

1. **No shared relay in relay-free mode**: the safer choice (see above).
2. **Name:** `chatty direct on` / `chatty direct off`.

## Progress

- [x] 1. `RelayConfig::owner` (an inbox carries messages only to and from its owner; to a visitor every
  other name looks offline, as a name nobody has). Test: `an_inbox_carries_messages_only_to_and_from_its_owner`.
- [x] 2. Chatty's own Tor as the SOCKS port too (`OnionService::start(.., socks: true, ..)`: Tor picks a free
  port on 127.0.0.1 and names it in its log). Tests: `the_socks_port_is_read_from_tors_log`;
  `a_real_tor_gives_its_own_socks_port_too`.
- [x] 3. Store and invite. The signed store holds `inboxes` (contact name to inbox, each a contact's) and
  `direct` (`{"inbox": ...}`: the mode is on, with your own inbox); both are left out when empty, so older
  stores read and sign as before, and both are in `NEWER_FIELDS`. An inbox must be a `.onion` with a
  certificate fingerprint (`Relay::check_inbox`). Invite codes: `chatty2.` = name, key, inbox (no flag: the
  version is the flag), its own checksum domain; `Invite::place` is `Relay` or `Inbox`. `chatty add` saves an
  inbox with the contact, never as your relay, and asks before replacing a different one (in the chat: says so
  and keeps it); `chatty invite` and `/invite` carry your inbox when the mode is on. A `chatty1.` code from a
  contact with an inbox leaves the inbox alone: stripping it from a code must not take it away. Tests:
  `inboxes_are_signed_belong_to_contacts_and_are_left_out_when_none`, `removing_a_contact_forgets_their_inbox`,
  `inboxes_and_the_mode_are_read_strictly`, `an_inbox_code_is_a_new_version_and_reads_back_as_an_inbox`,
  `an_inbox_is_an_onion_service_with_its_certificate`, `a_code_from_a_newer_chatty_says_so`,
  `add_saves_an_inbox_and_never_swaps_it_quietly`, `an_inbox_code_saves_the_inbox_and_never_becomes_your_relay`;
  the invite fuzz target has an inbox seed.
- [x] 4. The mesh (`src/mesh.rs`). `Inbox::start` runs your relay on 127.0.0.1 with you as its owner and
  a port for Tor, and reports who arrives and leaves (`RelayConfig::on_presence`, new). `Mesh::start` logs
  you in to it, then dials each contact's inbox once through Tor; a link that drops is redialled by the side
  that dialed it (three tries, then the friend dials you when back). Every few seconds links are checked
  against your contacts: a removed contact's link closes, a new contact (or a new address) is dialed.
  Routing as in "How it works" 4: a friend at your inbox beats a link you dialed. **Changed from the first
  plan**, which preferred the dialed link: with that, a forged inbox address (with a higher key than the
  friend's) would have won over the real friend at your inbox. A link to a friend's inbox knows that
  friend only. `send` splits a group by link; `send_file` sends over each link at once. Tests
  (`tests/mesh.rs`, a stand-in Tor that knows several onions): `the_one_who_comes_online_dials_and_both_chat`,
  `starting_at_once_leaves_one_link_at_the_lower_keys_inbox_and_loses_nothing`,
  `a_dropped_link_is_dialed_again_by_the_one_who_dialed_it`, `a_group_message_goes_to_each_member_over_their_own_link`
  (with a file), `a_removed_contact_is_unlinked_on_both_sides_and_not_let_back_in`,
  `a_forged_inbox_address_gets_nothing_and_never_wins_over_the_real_friend`; unit test
  `a_link_to_a_friends_inbox_knows_that_friend_only`. Each rule was broken on purpose once, and its test failed.
- [x] 5. The chat and commands. `chatty direct` / `on` / `off` (`cmd_direct`); the inbox's keys and certificate
  are in `~/.chatty/inbox/`, apart from a relay you share. `chat_direct` runs the inbox, its Tor and the mesh;
  the chat list marks who is online (`ChatList::online`), and the simple screens say so in a line.
  **Changed from the first plan**, which dialed each contact once: a dial made before Tor has connected, or
  before the friend's inbox is published, fails, so two friends who start together would never have met. A
  first dial is now tried again for about ten minutes (`Timing::first`), which also lets in a friend who was
  accepted meanwhile. Tests: `a_first_dial_that_fails_is_tried_again_until_the_friend_can_be_reached`,
  `a_friend_let_in_later_gets_in_without_starting_again`, `who_is_online_is_marked_where_it_is_known`,
  `two_friends_chat_without_a_relay` (the real program, with a stand-in `tor`),
  `relay_free_mode_without_tor_installed_says_so_and_stays_off`.
  Later: new people get relay-free mode from the first run ("Connect privately"), and Chatty gets Tor for those
  who have none (`tor_bundle.rs`).
- [ ] 6. Docs: done. Still to do: by hand on two machines, over the real Tor network.

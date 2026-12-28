# What is proved about Chatty's protocol

Models of login v5 and handshake v5, for
[ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05. It looks for
attacks with any number of logins and handshakes at once, by someone who
controls the network and the relay, has friends' identities of their own, and
replays, changes and mixes messages at will. They also have everyone's helper
key of another day: a chat signs with a helper key, and your identity key only
signs for which day that one counts (its certificate).

```sh
sudo apt-get install ocaml-nox ocaml-findlib m4   # then build ProVerif: ./build -nointeract
PROVERIF=path/to/proverif formal/run.sh           # a few minutes
```

It exits with an error if any result differs from what `run.sh` lists.

## Login (`login*.pv.m4`)

| Property | What it says |
|---|---|
| `admitted` | An inbox lets an honest friend in only if they logged in to this very inbox, on this very connection, and once for each login. A login can't be passed on or replayed. |
| `welcomed` | A visitor who is welcomed was let in by the owner they wanted, under their own name. |
| `owner_proven` | A visitor shows who they are only after the owner signed for this connection. |
| `visitor_name_secret_forever` | Nobody but the owner learns a visitor's name, not with a forged address in the invite, nor if every long-term key leaks later. |
| `visitor_hidden` | Nor can they tell which of two people they know is logging in. |
| `owner_key_unknown_without_invite` | Someone with only the address doesn't learn the owner's key. |
| `owner_hidden` | Nor can they tell whether two addresses are the same person's. |
| `owner_identity_unknown`, `visitor_identity_unknown` | A stolen helper key doesn't give the identity key. |

## Handshake (`handshake.pv.m4`)

| Property | What it says |
|---|---|
| `a_secret_forever`, `b_secret_forever` | What the initiator and the responder send stays secret, even if all identity and helper keys leak later. It holds if X25519 is broken from the start, and if ML-KEM is; not if both are. |
| `a_agrees`, `b_agrees` | If one side has a session, the other took part in it with the same keys, messages, names and relay, and once for each session. So a changed, moved, replayed or downgraded handshake gives no session. |
| `a_identity_unknown`, `b_identity_unknown` | A stolen helper key doesn't give the identity key. |

All of this holds against someone who stole the helper keys of another day, before or after. It also holds if the
initiator's helper key changes in the middle of a handshake, and a new one signs its last message (`UNLOCKED_BETWEEN`).

A login that is open is renewed when the helper keys change: each side signs the same login again with its next one
(`RENEWED`). All of the login's properties still hold then, and two more:

| Property | In words |
|---|---|
| `visitor_renews`, `owner_renews` | A renewal counts only if that person signed this very login, with that helper key. One can't be forged, or taken from another login. |

A session is renewed by a new handshake, so nothing is new there.

The initiator has its session first: a relay can hold back the last message, and then the friend has none yet.

`can_complete` and `can_renew` are checks on the model: ProVerif finds that a login, its renewal and a
handshake can succeed ("false": it can't prove that they never do).

## Weakened on purpose

Each of these must fail, and does, at the property it should:

| Weakened | What goes wrong |
|---|---|
| `NO_OWNER_PROOF`: the visitor doesn't check the owner's signature | A forged invite gets the visitor's name |
| `NO_BINDING`: signatures leave out the connection, the server and the owner | One inbox passes a login on to another |
| `NO_KNOCK`: the inbox signs for anyone | Anyone with the address learns the owner's key |
| `BROKEN_X25519` and `BROKEN_KEM` together | Messages can be read |
| `NO_KEM_IN_KEYS`, with X25519 broken | Messages can be read |
| `KEM_UNSIGNED`, with X25519 broken: no signature covers the ML-KEM key and ciphertext | The relay puts in its own, and reads |
| `NO_CONTEXT`: no names, keys or relay signed | The two sides disagree on who is talking |
| `NO_ANSWERS`: the reply doesn't sign the init | An old reply is taken for a new one |
| `NO_CONFIRM`: the responder doesn't wait for the confirmation | A replayed init starts a session |
| `SAME_DOMAIN`: signatures for older versions look the same | A signature of the old version passes for the certificate of a helper key |
| `NO_TIME`: nobody looks at the day in a certificate | A stolen helper key works forever |
| `STOLEN_TODAY`: this day's helper keys of both are stolen | Whoever has them can pose as either of the two, for this day. The identity keys stay unknown |
| `STOLEN_INITIATOR`, `STOLEN_RESPONDER`, `STOLEN_VISITOR`, `STOLEN_OWNER`: only that one's is stolen | Whoever has it can pose as that person to their friends, for this day |

What still holds when only one helper key of this day is stolen, and what falls:

| Stolen | Holds | Falls |
|---|---|---|
| the initiator's | `a_secret_forever`, `a_agrees` | `b_secret_forever`, `b_agrees` |
| the responder's | `b_secret_forever`, `b_agrees` | `a_secret_forever`, `a_agrees` |
| the inbox owner's | `admitted`, `owner_key_unknown_without_invite` | `welcomed`, `owner_proven`, `visitor_name_secret_forever` |
| the visitor's | `welcomed`, `owner_proven`, `visitor_name_secret_forever`, `owner_key_unknown_without_invite` | `admitted` |

So whoever steals your helper key can pose as you, but not as your friends to you. A session that you have with a friend
is really with them, and what you send in it stays secret.

## What this doesn't say

- **Everyone agrees what day it is.** Someone whose clock is set back accepts old helper keys.
- **When a login or a session ends.** The model says who can open one on which day, not how long it stays open. Chatty ends each
  at most 10 minutes after the first of the two helper keys has run out, unless it was renewed. Tests check that
  (`tests/day.rs`, and `a_chat_goes_on_over_the_end_of_every_day` in `tests/mesh.rs`), not the model.
- **It is a model, not the program.** Nothing checks that the Rust code does the same.
- **The cryptography is taken to be perfect.** Signatures can't be forged, hashes
  don't collide, random numbers can't be guessed. A quantum computer that forges
  Ed25519 signatures while you chat is outside it: only reading later is covered.
- **TLS is a sketch**: one fresh key from both ends, signed by the certificate's
  key. The real one has proofs of its own.
- **X25519 is modelled without its special points.** Chatty refuses those
  (a "non-contributory" result); the model doesn't try them.
- **Sizes, timing, error texts, limits on requests and Tor aren't in it.** Nor is
  who is a contact, looked up after the login; nor the ratchet, re-keying and
  groups after the handshake; nor that an old `hello` is only told to upgrade.
- **Whoever has your key and address can check that they belong together, and
  that you are online.** That is what an invite is for. Someone who puts a forged
  address in an invite can also test, against keys they already know, whom the
  visitor meant to reach, though not who the visitor is.

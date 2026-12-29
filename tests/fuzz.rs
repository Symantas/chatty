// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Mutation fuzzing of everything that parses what others send.
//!
//! Release builds abort on a panic (and on integer overflow), so one reachable
//! panic in a decoder would let a relay, a friend, or a stranger before login
//! crash Chatty. Each target gets valid inputs, mutated many times over: bytes
//! flipped, inserted, deleted, repeated, spliced from other inputs, and tokens
//! that parsers often get wrong (huge numbers, lone surrogates, deep nesting).
//! Nothing may panic, and decoding may only ever refuse or succeed.
//!
//! Deterministic (a fixed seed), so a failure can be reproduced; set
//! CHATTY_FUZZ_ROUNDS for a longer run.

use std::io::Write;
use std::time::SystemTime;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chatty::bridges::Bridges;
use chatty::chats::{open_body, seal_body, unpad, ChatBody};
use chatty::crypto::{
    Certificate, Confirm, Context, Handshake, Helper, Identity, Init, Proof, Reply, Responder, Session, Signer, Step, CERTIFICATE_SIZE,
    KEM_CIPHERTEXT_SIZE, KEM_KEY_SIZE,
};
use chatty::files::{OutgoingFile, MAX_FILE_SIZE};
use chatty::group_check::Item;
use chatty::invite::Invite;
use chatty::json;
use chatty::keystore::{KeyringAnchor, Relay};
use chatty::protocol::{FrameReader, Message};
use chatty::screen::{notice, Line, Style};
use chatty::tor_bundle::Program;

/// xorshift64*: small, fast, and the same everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const TOKENS: &[&[u8]] = &[
    b"\"",
    b"{",
    b"}",
    b"[",
    b"]",
    b",",
    b":",
    b"null",
    b"true",
    b"-1",
    b"0",
    b"1.0",
    b"1e309",
    b"-0",
    b"18446744073709551615",
    b"18446744073709551616",
    b"340282366920938463463374607431768211456",
    b"\\u0000",
    b"\\ud800",
    b"\\udfff\\ud800",
    b"\\u001b[2J",
    b"\xc3\x28",
    b"\xff",
    b"\xf0\x9f\x98",
    b"AAAA",
    b"====",
    b"\"type\":\"cipher\"",
    b"\"counter\":",
    b"\"index\":",
    b"\"size\":",
    b"\"count\":",
    b"\"version\":",
    b"\x00",
];

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut data = seeds[rng.below(seeds.len())].clone();
    for _ in 0..1 + rng.below(8) {
        let at = rng.below(data.len() + 1);
        match rng.below(9) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 => data.insert(at, rng.next() as u8),
            2 if !data.is_empty() => {
                let end = (at + 1 + rng.below(16)).min(data.len());
                data.drain(at.min(data.len() - 1)..end);
            }
            3 => {
                let token = TOKENS[rng.below(TOKENS.len())];
                data.splice(at..at, token.iter().copied());
            }
            4 if !data.is_empty() => {
                // repeat a piece
                let start = rng.below(data.len());
                let end = (start + 1 + rng.below(64)).min(data.len());
                let piece = data[start..end].to_vec();
                data.splice(at..at, piece);
            }
            5 => {
                // splice in part of another input
                let other = &seeds[rng.below(seeds.len())];
                if !other.is_empty() {
                    let start = rng.below(other.len());
                    let end = (start + 1 + rng.below(128)).min(other.len());
                    data.splice(at..at, other[start..end].iter().copied());
                }
            }
            6 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = b"\"{}[],:0123456789-+.eE\\ntfu"[rng.below(27)];
            }
            7 => data.truncate(at),
            _ => {
                let depth = 1 + rng.below(200);
                let open = if rng.below(2) == 0 { b"[" } else { b"{" };
                data.splice(at..at, std::iter::repeat_n(open[0], depth));
            }
        }
    }
    data
}

fn rounds() -> usize {
    std::env::var("CHATTY_FUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000)
}

fn fuzz(name: &str, seed: u64, seeds: Vec<Vec<u8>>, mut target: impl FnMut(&[u8])) {
    assert!(!seeds.is_empty(), "{name}: no seeds");
    for input in &seeds {
        target(input); // the seeds themselves first
    }
    let mut rng = Rng(seed);
    for _ in 0..rounds() {
        let input = mutate(&mut rng, &seeds);
        target(&input);
    }
}

fn proof(byte: u8) -> Proof {
    Proof { certificate: Certificate::from_bytes([byte; CERTIFICATE_SIZE]), signature: [byte; 64] }
}

fn messages() -> Vec<Vec<u8>> {
    let peer = || "bob".to_owned();
    [
        Message::Hello { nonce: [1; 32], proof: [8; 32] },
        Message::OtherHello { version: 3 },
        Message::Challenge { nonce: [2; 32], server: "relay.example.org".into(), proof: proof(7) },
        Message::Auth { username: "alice".into(), identity: [1; 32], proof: proof(3) },
        Message::Welcome,
        Message::Ping,
        Message::Error { reason: "nope ünï 😀".into() },
        Message::Undeliverable { peer: peer() },
        Message::Offer {
            peer: peer(),
            step: Step::Init(Init { ephemeral: [4; 32], kem_key: Box::new([6; KEM_KEY_SIZE]), proof: proof(5) }),
        },
        Message::Offer {
            peer: peer(),
            step: Step::Reply(Reply {
                ephemeral: [4; 32],
                kem_ciphertext: Box::new([6; KEM_CIPHERTEXT_SIZE]),
                answers: [7; 32],
                proof: proof(5),
            }),
        },
        Message::Offer { peer: peer(), step: Step::Confirm(Confirm { init: [4; 32], answers: [7; 32], proof: proof(5) }) },
        Message::Cipher { peer: peer(), counter: u64::MAX, ciphertext: vec![6; 100] },
    ]
    .iter()
    .map(|m| m.encode().unwrap())
    .collect()
}

fn chat_bodies() -> Vec<Vec<u8>> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a file.txt");
    std::fs::File::create(&path).unwrap().write_all(&vec![7u8; 3_000]).unwrap();
    let mut bodies = vec![
        ChatBody::text("hello", None).unwrap(),
        ChatBody::text("to the group", Some("friends")).unwrap(),
        ChatBody::check("friends", vec![Item { reference: [1; 16], sender: [2; 16], digest: [3; 32] }; 3]).unwrap(),
        ChatBody::stop([4; 16]),
        ChatBody { acked: Some(5), prev_sent: Some(3), ..ChatBody::ack() },
    ];
    for part in OutgoingFile::open(&path, MAX_FILE_SIZE).unwrap().parts().unwrap() {
        bodies.push(ChatBody::file(part.unwrap(), Some("friends")).unwrap());
    }
    bodies.iter().map(|b| b.encode().unwrap()).collect()
}

#[test]
fn wire_messages() {
    fuzz("Message::decode", 0x5eed_0001, messages(), |input| {
        if let Ok(message) = Message::decode(input) {
            // Anything accepted is valid, and encodes back to something accepted.
            let again = message.encode().expect("a decoded message encodes");
            assert_eq!(Message::decode(&again).unwrap(), message);
        }
    });
}

#[test]
fn chat_bodies_and_padding() {
    let seeds = chat_bodies();
    fuzz("ChatBody::decode", 0x5eed_0002, seeds.clone(), |input| {
        if let Ok(body) = ChatBody::decode(input) {
            assert!(body.validate().is_ok());
        }
    });
    let padded: Vec<Vec<u8>> = seeds.iter().map(|s| chatty::chats::pad(s).unwrap()).collect();
    fuzz("unpad", 0x5eed_0003, padded, |input| {
        let _ = unpad(input);
    });
    let sealed: Vec<Vec<u8>> = seeds.iter().map(|s| seal_body(&ChatBody::decode(s).unwrap()).unwrap()).collect();
    fuzz("open_body", 0x5eed_000b, sealed, |input| {
        if let Ok(body) = open_body(input) {
            assert_eq!(seal_body(&body).unwrap(), input, "more than one sealing for a body");
        }
    });
}

#[test]
fn strict_json() {
    let mut seeds = messages();
    seeds.extend(chat_bodies());
    seeds.push(br#"{"a":[1,2.5,-3e7,null,true,false,"x\u00e9\n"],"b":{"c":{}}}"#.to_vec());
    fuzz("json::parse", 0x5eed_0004, seeds, |input| {
        if let Ok(value) = json::parse(input) {
            // Whatever parses, the canonical writer handles (or refuses floats), without panicking.
            let _ = json::dumps(&value, true);
        }
    });
}

#[test]
fn invites() {
    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    let dee = Identity::generate();
    let inbox = Relay::new(ONION, 7878, Some([4; 32])).unwrap();
    let client = chatty::tor_auth::ClientSecret::new(|secret| *secret = [3; 32]).public();
    let real: Vec<Invite> = ["dee", "a_name_as_long_as_names_can_be_32"].map(|name| Invite::new(name, &dee, inbox.clone(), client)).into();
    let mut seeds: Vec<Vec<u8>> = real.iter().map(|i| i.encode().into_bytes()).collect();
    seeds.extend(["chatty1.AAAA", "chatty2.AAAA", "chatty4.AAAA"].map(|older| older.as_bytes().to_vec()));
    fuzz("Invite::decode", 0x5eed_0005, seeds, |input| {
        if let Ok(text) = std::str::from_utf8(input) {
            if let Ok(invite) = Invite::decode(text) {
                // Whatever is changed in a code that dee signed, it is no code of dee's any more.
                assert!(real.contains(&invite), "accepted a forged code");
            }
        }
    });
    // The same below the base64, where a change is always one to what the code says.
    let raw = |i: &Invite| URL_SAFE_NO_PAD.decode(&i.encode()["chatty3.".len()..]).unwrap();
    fuzz("Invite::decode, changed inside", 0x5eed_0015, real.iter().map(raw).collect(), |input| {
        if let Ok(invite) = Invite::decode(&format!("chatty3.{}", URL_SAFE_NO_PAD.encode(input))) {
            assert!(real.contains(&invite), "accepted a forged code");
        }
    });
    // Signed by a friend who means harm: still only what makes sense, and it reads back the same.
    let payloads = real.iter().map(|i| raw(i)[..raw(i).len() - 64].to_vec()).collect();
    fuzz("Invite::decode, signed", 0x5eed_0025, payloads, |input| {
        let signature = dee.sign(&[b"chatty/invite/v3", input].concat());
        if let Ok(invite) = Invite::decode(&format!("chatty3.{}", URL_SAFE_NO_PAD.encode([input, &signature].concat()))) {
            assert_eq!(Invite::decode(&invite.encode()).unwrap(), invite);
            assert!(invite.inbox.check_inbox().is_ok() && chatty::tor_auth::check_client_key(&invite.client).is_ok());
        }
    });
}

#[test]
fn keyring_anchor_values() {
    let seeds = vec![format!("0:{}", "a".repeat(64)).into_bytes(), format!("18446744073709551615:{}", "0f".repeat(32)).into_bytes()];
    fuzz("KeyringAnchor::parse_value", 0x5eed_0006, seeds, |input| {
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = KeyringAnchor::parse_value(text);
        }
    });
}

fn context(own: &str, peer: &str) -> Context {
    Context { version: 5, relay: "relay.example.org".into(), own_name: own.into(), peer_name: peer.into() }
}

/// A whole handshake: (alice's session, bob's session).
fn sessions(alice: &Signer, bob: &Signer) -> (Session, Session) {
    let (mut a, init) = Handshake::initiate(alice, *bob.public(), context("alice", "bob")).unwrap();
    let (mut b, reply) = Responder::respond(bob, *alice.public(), context("bob", "alice"), &init).unwrap();
    let (at_alice, confirm) = a.complete(alice, &reply).unwrap();
    (at_alice, b.confirm(&confirm).unwrap())
}

fn offer(step: Step) -> Vec<u8> {
    Message::Offer { peer: "alice".into(), step }.encode().unwrap()
}

/// Mutated handshake messages, decoded as a client would: only the genuine
/// one is ever accepted, at its own stage; anything else is refused, never a panic.
#[test]
fn handshakes_refuse_forgeries() {
    let (alice, bob) = (Signer::generate(), Signer::generate());
    let (mut a, init) = Handshake::initiate(&alice, *bob.public(), context("alice", "bob")).unwrap();
    let (mut b, reply) = Responder::respond(&bob, *alice.public(), context("bob", "alice"), &init).unwrap();
    let (_, confirm) = a.complete(&alice, &reply).unwrap();
    let (mut a, fresh_init) = Handshake::initiate(&alice, *bob.public(), context("alice", "bob")).unwrap();
    let seeds = vec![offer(Step::Init(init.clone())), offer(Step::Reply(reply.clone())), offer(Step::Confirm(confirm.clone()))];
    fuzz("handshake messages", 0x5eed_000a, seeds, |input| {
        let Ok(Message::Offer { step, .. }) = Message::decode(input) else { return };
        match step {
            Step::Init(candidate) => {
                if Responder::respond(&bob, *alice.public(), context("bob", "alice"), &candidate).is_ok() {
                    assert!(candidate == init || candidate == fresh_init, "accepted a forged Init");
                }
            }
            // Answers an older Init of alice's: at best stale, never accepted.
            Step::Reply(candidate) => assert!(a.complete(&alice, &candidate).is_err(), "accepted a forged Reply"),
            Step::Confirm(candidate) => {
                if b.confirm(&candidate).is_ok() {
                    assert_eq!(candidate, confirm, "accepted a forged Confirm");
                    let (again, _) = Responder::respond(&bob, *alice.public(), context("bob", "alice"), &init).unwrap();
                    b = again; // a fresh candidate, for the rest of the run
                }
            }
        }
    });
}

/// Certificates come from anyone. Only the genuine one counts, and only at its time, whatever the bytes.
#[test]
fn certificates_refuse_forgeries() {
    let (alice, now) = (Identity::generate(), SystemTime::now());
    let helper = Signer::new(Helper::new(&alice, now));
    let payload = |by: &Certificate| [b"a login".as_slice(), by.as_bytes()].concat();
    let genuine = helper.sign(payload).unwrap();
    let seed = [genuine.certificate.as_bytes().as_slice(), &genuine.signature].concat();
    fuzz("certificates", 0x5eed_0031, vec![seed], |input| {
        let Some((certificate, rest)) = input.split_first_chunk::<CERTIFICATE_SIZE>() else { return };
        let Ok(signature) = rest.try_into() else { return };
        let proof = Proof { certificate: Certificate::from_bytes(*certificate), signature };
        if proof.check(alice.public(), now, payload).is_ok() {
            assert_eq!(proof, genuine, "accepted a forged certificate");
        }
    });
}

/// A signed handshake's keys and ciphertexts come from a contact, who may be malicious:
/// anything at all that is signed properly may only be refused or answered.
#[test]
fn signed_handshake_messages_of_any_content() {
    let (alice, bob) = (Signer::generate(), Signer::generate());
    let (_, init) = Handshake::initiate(&alice, *bob.public(), context("alice", "bob")).unwrap();
    let (_, reply) = Responder::respond(&bob, *alice.public(), context("bob", "alice"), &init).unwrap();
    let seed = |ephemeral: &[u8; 32], kem: &[u8]| [ephemeral.as_slice(), kem].concat();
    let seeds = vec![seed(&init.ephemeral, init.kem_key.as_slice()), seed(&reply.ephemeral, reply.kem_ciphertext.as_slice())];
    let mut tried = 0;
    fuzz("signed handshake messages", 0x5eed_000c, seeds, |input| {
        tried += 1;
        if tried % 20 != 0 || input.len() < 32 {
            return; // each one costs signatures and key exchanges
        }
        let mut padded = input.to_vec();
        padded.resize(32 + KEM_KEY_SIZE, 0);
        let ephemeral = padded[..32].try_into().unwrap();
        let mut init = Init { ephemeral, kem_key: Box::new(padded[32..].try_into().unwrap()), proof: proof(0) };
        let step = Step::Init(init.clone());
        init.proof = alice.sign(|by| step.payload(&context("alice", "bob"), alice.public(), bob.public(), by)).unwrap();
        let _ = Responder::respond(&bob, *alice.public(), context("bob", "alice"), &init);
        let (mut a, honest) = Handshake::initiate(&alice, *bob.public(), context("alice", "bob")).unwrap();
        let kem_ciphertext = Box::new(padded[32..32 + KEM_CIPHERTEXT_SIZE].try_into().unwrap());
        let mut reply = Reply { ephemeral, kem_ciphertext, answers: honest.hash(), proof: proof(0) };
        let step = Step::Reply(reply.clone());
        reply.proof = bob.sign(|by| step.payload(&context("bob", "alice"), bob.public(), alice.public(), by)).unwrap();
        let _ = a.complete(&alice, &reply);
    });
}

#[test]
fn received_file_names() {
    use chatty::files::{safe_name, safe_name_checked};
    let seeds: Vec<Vec<u8>> = ["photo.jpg", "../../x.exe", "desktop.ini", "a\u{3164}\u{202e}gpj.exe", "CON .txt", "-rf", "x.library-ms"]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    fuzz("safe_name", 0x5eed_0009, seeds, |input| {
        let Ok(sent) = std::str::from_utf8(input) else { return };
        let saved = safe_name_checked(sent);
        let name = &saved.name;
        assert!(!name.is_empty() && name.chars().count() <= 122 && name.len() <= 202, "{sent:?} -> {name:?}");
        assert!(!name.contains(['/', '\\', ':', '\0']) && !name.starts_with(['.', '-', ' ']), "{sent:?} -> {name:?}");
        assert!(name.chars().all(|c| !c.is_control()), "{sent:?} -> {name:?}");
        assert!(!name.contains("  ") && !name.ends_with(['.', ' ']), "{sent:?} -> {name:?}");
        let extension = name.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default();
        assert!(!["exe", "lnk", "url", "scf", "bat", "js"].contains(&extension.as_str()), "{sent:?} -> {name:?}");
        assert!(!safe_name_checked(name).neutralised || name.len() > 100, "defused once is enough: {sent:?} -> {name:?}");
        let _ = safe_name(name);
    });
}

/// Photos about to be sent, mutated (you may have them from anyone): cleaned
/// or refused, never a panic, and what is clean stays as it is.
#[test]
fn photos_to_clean() {
    use chatty::clean::{clean, Kind};
    let exif = b"Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\x06\0\0\0\0\0\0";
    let mut jpeg = b"\xFF\xD8\xFF\xE1\0\x22".to_vec();
    jpeg.extend_from_slice(exif);
    jpeg.extend_from_slice(b"\xFF\xFE\0\x04hi\xFF\xDB\0\x43\0");
    jpeg.extend_from_slice(&[1; 64]);
    jpeg.extend_from_slice(b"\xFF\xC0\0\x0B\x08\0\x08\0\x08\x01\x01\x11\0\xFF\xDA\0\x08\x01\x01\0\0\x3F\0\x12\xFF\0\x34\xFF\xD9rest");
    // A black pixel, with a comment.
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0\x3a\x7e\x9b\x55\
                \0\0\0\x02tEXthi\0\0\0\0\0\0\0\0IDAT\x35\xaf\x06\x1e\0\0\0\0IEND\xae\x42\x60\x82"
        .to_vec();
    let mut webp = b"RIFF\x60\0\0\0WEBPVP8X\x0a\0\0\0\x0a\0\0\0\0\0\0\0\0\0ANMF\x1a\0\0\0".to_vec();
    webp.extend_from_slice(&[0; 16]);
    webp.extend_from_slice(b"VP8 \x02\0\0\0hiEXIF\x20\0\0\0");
    webp.extend_from_slice(exif);
    webp.extend_from_slice(b"XMP \x02\0\0\0hi");
    let length = webp.len() as u32 - 8;
    webp[4..8].copy_from_slice(&length.to_le_bytes());
    let seeds = vec![jpeg, png, webp];
    for seed in &seeds {
        assert!(clean(Kind::of(seed).unwrap(), seed).is_ok(), "{seed:?}");
    }
    fuzz("clean::clean", 0x5eed_000d, seeds, |input| {
        for kind in [Kind::Jpeg, Kind::Png, Kind::WebP] {
            if let Ok(cleaned) = clean(kind, input) {
                assert_eq!(Kind::of(&cleaned), Some(kind));
                assert_eq!(clean(kind, &cleaned).as_ref(), Ok(&cleaned));
            }
        }
    });
}

#[test]
fn sessions_refuse_forged_ciphertexts() {
    let (alice, bob) = (Signer::generate(), Signer::generate());
    let (mut to_bob, mut at_bob) = sessions(&alice, &bob);
    let ad = b"alice->bob";
    let sent: Vec<(u64, Vec<u8>)> = (0..4).map(|i| to_bob.encrypt(format!("message {i}").as_bytes(), ad).unwrap()).collect();
    let seeds: Vec<Vec<u8>> = sent.iter().map(|(_, c)| c.clone()).collect();
    let mut rng = Rng(0x5eed_0007);
    fuzz("Session::decrypt", 0x5eed_0008, seeds, |input| {
        let counter = match rng.below(4) {
            0 => rng.below(8) as u64,
            1 => u64::MAX - rng.below(3) as u64,
            2 => 1000 + rng.below(5) as u64,
            _ => rng.next(),
        };
        // Only a message Alice really sent, at its own counter, is ever accepted
        // (and then only once); anything forged or damaged is refused, never a panic.
        if at_bob.decrypt(counter, input, ad).is_ok() {
            assert!(sent.iter().any(|(c, bytes)| *c == counter && bytes.as_slice() == input), "accepted a forgery");
        }
    });
}

#[test]
fn frames_from_a_stream() {
    let mut frames: Vec<Vec<u8>> = Vec::new();
    for body in messages() {
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        frames.push(frame);
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let rounds = rounds() / 4;
    let mut rng = Rng(0x5eed_0009);
    runtime.block_on(async {
        for _ in 0..rounds {
            let stream = mutate(&mut rng, &frames);
            let mut reader = FrameReader::new(&stream[..], None);
            // Read until the stream breaks or ends: every result is a message or an error.
            for _ in 0..16 {
                if reader.receive().await.is_err() {
                    break;
                }
            }
        }
    });
}

/// What a Tor proxy answers, mutated: the whole SOCKS5 conversation (method,
/// login, CONNECT reply) must end in success or a refusal, never a panic,
/// and never read past what the answer announced.
#[test]
fn tor_proxy_answers() {
    use chatty::tor;
    let seeds: Vec<Vec<u8>> = vec![
        vec![5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        vec![5, 2, 1, 0, 5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80],
        vec![5, 2, 1, 0, 5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80],
        vec![5, 2, 1, 0, 5, 0xf0, 0, 1, 0, 0, 0, 0, 0, 0],
        vec![5, 0xff],
    ];
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    fuzz("tor::negotiate", 0x5eed_000a, seeds, |input| {
        runtime.block_on(async {
            let mut proxy = tokio::io::join(input, tokio::io::sink());
            let _ = tor::negotiate(&mut proxy, "isolation", "relay.example.org", 7878).await;
            let _ = tor::read_reply(&mut &input[..]).await;
        });
    });
    let names = vec![b"2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion".to_vec(), b"x.onion".to_vec()];
    fuzz("tor::check_onion", 0x5eed_000b, names, |input| {
        if let Ok(text) = std::str::from_utf8(input) {
            if tor::is_onion(text) {
                let _ = tor::check_onion(text);
            }
            let _ = Relay::new(text, 7878, None);
        }
    });
}

#[test]
fn what_lyrebird_says() {
    let seeds = [
        "VERSION 1",
        "CMETHOD obfs4 socks5 127.0.0.1:4242",
        "CMETHOD snowflake socks5 [::1]:1 ARGS=a",
        "CMETHOD-ERROR webtunnel no",
        "CMETHODS DONE",
    ];
    fuzz("lyrebird", 15, seeds.map(|line| line.as_bytes().to_vec()).to_vec(), |data| {
        // What is taken from it ends up in Tor's settings: no more than a known name, and a port on this computer.
        if let chatty::bridges::Said::Port(name, address) = chatty::bridges::hear(&String::from_utf8_lossy(data)) {
            assert!(["obfs4", "webtunnel", "snowflake", "meek_lite"].contains(&name.as_str()), "{name:?}");
            assert!(address.ip().is_loopback() && address.port() != 0, "{address}");
        }
    });
}

/// What root wrote down about the locked program: whatever is read says the same once written again.
#[cfg(target_os = "linux")]
#[test]
fn hashes_of_the_program() {
    use chatty::lockdown::sums::Sums;
    let (first, hash) = ("Hashes of Chatty's program, which only root can read. Written by: chatty guard on", "0f".repeat(32));
    let seed = format!("{first}\nfile 100 1700000000 5\nprogram {hash}\ncode 0 50 {hash}\ncode 50 50 {hash}\n");
    let read = Sums::parse(&seed).expect("the seed is what Chatty writes");
    assert_eq!(read.text(), seed);
    fuzz("hashes of the program", 27, vec![seed.into_bytes()], |data| {
        let Some(sums) = std::str::from_utf8(data).ok().and_then(Sums::parse) else { return };
        assert_eq!(Sums::parse(&sums.text()), Some(sums.clone()));
        for (offset, room) in [(0, 0), (0, 50), (50, u64::MAX), (u64::MAX, u64::MAX)] {
            assert!(sums.code(offset, room).is_none_or(|(length, _)| length <= room));
        }
    });
}

#[test]
fn bridges() {
    let print = "0123456789ABCDEF0123456789ABCDEF01234567";
    let seeds = vec![
        format!("# mine\nBridge 192.0.2.1:443 {print}\n").into_bytes(),
        format!("obfs4 [2001:db8::1]:443 {print} cert=a/b+c iat-mode=0\r\nsnowflake\n").into_bytes(),
        format!("webtunnel 192.0.2.3:1 {print} url=https://example.org/a ver=0.0.1").into_bytes(),
    ];
    fuzz("bridges", 14, seeds, |data| {
        let Ok(text) = std::str::from_utf8(data) else { return };
        let program = Program { path: "tor".into(), libraries: None, transports: Some("/lyrebird".into()), own: false };
        let Ok(bridges) = Bridges::parse(text) else { return };
        // Whatever is accepted gives these settings only.
        let Ok(settings) = bridges.settings(&program, &mut std::process::Command::new("tor")) else { return };
        let mut lines = settings.lines();
        assert_eq!(lines.next(), Some("UseBridges 1"));
        assert!(lines.all(|l| l.starts_with("Bridge ") || l.starts_with("ClientTransportPlugin ")), "{settings:?}");
        assert!(settings.bytes().all(|c| c == b'\n' || c == b' ' || c.is_ascii_graphic()), "{settings:?}");
    });
}

/// What arrives on a relay's Tor port, mutated: the circuit is read from
/// Tor's PROXY header or the connection is refused, never a panic.
#[test]
fn tor_proxy_headers() {
    let seeds = vec![
        b"PROXY TCP6 fc00:dead:beef:4dad::0:1 ::1 1 7878\r\n".to_vec(),
        b"PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 7878\r\n".to_vec(),
    ];
    fuzz("server::parse_proxy_header", 0x5eed_000c, seeds, |input| {
        // (any spelling of an address in Tor's range is accepted: only Tor reaches that port)
        if let Some(circuit) = chatty::server::parse_proxy_header(input) {
            assert!(input.starts_with(b"PROXY TCP6 ") && input.ends_with(b"\r\n"), "{circuit}");
        }
    });
}

/// What Chatty's processes say to each other, mutated: one of them may have been broken into. What is
/// read is within its limits, and says the same when it is written again.
#[test]
fn what_the_parts_of_chatty_say() {
    use chatty::files::{Look, NotSaved};
    use chatty::integrity::Finding;
    use chatty::logging::Level;
    use chatty::parts::wire::{
        Begin, Checks, ClipboardAsks, ClipboardSays, Confirmed, Debugged, EraseNow, Erased, FileToSend, FromFiles, FromLauncher,
        FromNetwork, Kept, KeyringAsks, KeyringSays, LockAsks, LockSays, Looked, NetworkAsks, NetworkGets, NotOpen, Notice, StartAsks,
        StartSays, ToFiles, ToLauncher, ToNetwork, TorAsks, TorIs, TorSays, WindowAsks, WindowGets, Wire, HEADER,
    };
    use chatty::surface::{Area, FilesTo, FromWindow, Icon, Picture, Pointer, Shape, ToWindow, Weight};
    use chatty::tor::{Memory, Place};
    use chatty::tor_auth::{Access, ClientSecret};
    use chatty::triggers::{Watching, Why};
    use secret_input::{KeyCode, KeyEvent, KeyModifiers};

    fn read<M: Wire>(input: &[u8]) {
        if let Ok(message) = M::decode(input) {
            assert!(input.len() <= HEADER + M::MAX);
            let again = message.encode();
            assert_eq!(M::decode(&again).unwrap().encode(), again);
        }
    }
    let host = || format!("{}id.onion", "a".repeat(54));
    let key = || b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_vec();
    let mut seeds: Vec<Vec<u8>> = [
        ToNetwork::Start { host: host(), username: "alice".into(), owner: [1; 32], certificate: key(), key: key().into() },
        ToNetwork::Dial { id: 1, host: host(), port: 7878, pin: [2; 32], timeout_ms: 60_000 },
        ToNetwork::Home { binding: [3; 32] },
        ToNetwork::Signed { id: 2, proof: Some(proof(4)) },
        ToNetwork::Signed { id: 2, proof: None },
        ToNetwork::Member { id: 3, yes: true },
        ToNetwork::Stop,
        ToNetwork::Alive,
    ]
    .iter()
    .map(|message| message.encode().to_vec())
    .collect();
    let why = || "nothing answers".to_owned();
    let from_network = [
        FromNetwork::Started,
        FromNetwork::Failed,
        FromNetwork::Open { id: 1, binding: [1; 32] },
        FromNetwork::NotOpen { id: 1, why: NotOpen::NotInvited },
        FromNetwork::Sign { id: 1, binding: [1; 32], theirs: [2; 32], ours: [3; 32] },
        FromNetwork::Member { id: 1, name: "bob".into(), key: [4; 32] },
        FromNetwork::Presence { name: "bob".into(), online: true },
        FromNetwork::Notice(Notice::MoreRefused(7)),
        FromNetwork::Alive,
    ];
    seeds.extend(from_network.iter().map(|message| message.encode().to_vec()));
    seeds.push(ToLauncher::Listen { place: Place::here(0) }.encode().to_vec());
    #[cfg(unix)]
    seeds.push(ToLauncher::TorAt { place: Some(Place::Socket("/home/alice/.chatty/inbox/tor/socks.sock".into())) }.encode().to_vec());
    seeds.push(ToLauncher::TorAt { place: None }.encode().to_vec());
    seeds.push(FromLauncher::Listening { place: Place::here(1) }.encode().to_vec());
    seeds.push(FromLauncher::Failed { why: why() }.encode().to_vec());
    seeds.push(NetworkAsks::Tor { id: 1 }.encode().to_vec());
    seeds.push(NetworkGets::Tor { id: 1 }.encode().to_vec());
    seeds.push(NetworkGets::NoTor { id: 1, why: why() }.encode().to_vec());
    seeds.push(ToLauncher::ToSend { id: 1, path: "/home/alice/me.jpg".into() }.encode().to_vec());
    seeds.push(FileToSend { id: 1 }.encode().to_vec());
    for bridges in [Ok("obfs4\nsnowflake".to_owned()), Err("no bridges".to_owned())] {
        let begin = Begin { home: "/home/alice/.chatty".into(), bridges, own_tor: true, looks: true };
        seeds.push(ToLauncher::Begin(begin).encode().to_vec());
    }
    seeds.push(ToLauncher::EraseOnDebugger(true).encode().to_vec());
    seeds.push(FromLauncher::Begun { parts: [1, 2, 3] }.encode().to_vec());
    let found = vec![Finding::ForeignAccess(why()), Finding::Interference(why()), Finding::ToolName(why()), Finding::Blinded(why())];
    seeds.push(ToLauncher::Look.encode().to_vec());
    seeds.push(FromLauncher::Looked { findings: found.clone() }.encode().to_vec());
    seeds.push(FromLauncher::Beside { names: vec!["work".into(), "club".into()] }.encode().to_vec());
    let secret = std::sync::Arc::new(ClientSecret::new(|secret| *secret = [7; 32]));
    let access = Access { friends: [[1; 32], [2; 32]].into(), inboxes: [host()].into(), secret: Some(secret) };
    seeds.push(TorAsks::Start { port: Some(7878), access: access.clone() }.encode().to_vec());
    seeds.push(TorAsks::Look { access: Some(access) }.encode().to_vec());
    let tor = TorIs { path: "/usr/bin/tor".into(), own: false, memory: Memory::Open(why()) };
    let socks = || Place::here(9050);
    seeds.push(TorSays::Started { address: host(), place: socks(), tor: tor.clone() }.encode().to_vec());
    seeds.push(TorSays::Runs { restarts: 2, tor, log: vec![(Level::Warning, why())] }.encode().to_vec());
    seeds.push(TorSays::Failed { why: "Tor ended:\nsaid Tor".into() }.encode().to_vec());
    seeds.push(KeyringAsks::Get { of: Kept::Anchor, name: "/home/alice/.chatty".into() }.encode().to_vec());
    seeds.push(KeyringAsks::Set { of: Kept::Secret, name: "ab".into(), value: b"cd".to_vec().into() }.encode().to_vec());
    seeds.push(KeyringSays::Value(b"cd".to_vec().into()).encode().to_vec());
    seeds.push(KeyringSays::Failed { why: why() }.encode().to_vec());
    seeds.push(ClipboardAsks::Copy("chatty3.x".to_owned().into()).encode().to_vec());
    seeds.push(ClipboardSays::Pasted("chatty3.x".to_owned().into()).encode().to_vec());
    seeds.push(EraseNow.encode().to_vec());
    seeds.push(Erased("Erased.\nAll of it.".into()).encode().to_vec());
    seeds.push(Looked(found).encode().to_vec());
    seeds.push(LockAsks::Lock { id: 1, why: Why::Slept }.encode().to_vec());
    for watching in [Watching::All, Watching::NotHere(why()), Watching::Failed(why())] {
        seeds.push(LockAsks::Watching(watching).encode().to_vec());
    }
    seeds.push(LockSays::CanLock.encode().to_vec());
    seeds.push(LockSays::Locked { id: 1, hidden: true }.encode().to_vec());
    let to_files = [
        ToFiles::Folders { home: "/home/alice/.chatty".into(), downloads: "/home/alice/Downloads/chatty".into() },
        ToFiles::Begin { sender: "bob".into(), size: 5, spare: 1 << 30 },
        ToFiles::Write { id: 1, data: b"hello".to_vec() },
        ToFiles::Finish { id: 1, sender: "bob".into(), name: "photo.jpg".into() },
        ToFiles::Read { id: 1, offset: 65536, length: 65536 },
        ToFiles::Look { id: 1 },
        ToFiles::Alive,
    ];
    seeds.extend(to_files.iter().map(|message| message.encode().to_vec()));
    let from_files = [
        FromFiles::Begun { id: 1, set_aside: true },
        FromFiles::Saved { name: "photo.jpg".into() },
        FromFiles::NotSaved(NotSaved::Full(7)),
        FromFiles::NotSaved(NotSaved::System(13)),
        FromFiles::Seen(Look::Cleaned(chatty::clean::Kind::Png, 9)),
        FromFiles::Data(b"hello".to_vec()),
        FromFiles::NotRead(5),
    ];
    seeds.extend(from_files.iter().map(|message| message.encode().to_vec()));
    let (area, color) = (Area { x: -3, y: 40, width: 200, height: 30 }, (1, 2, 255));
    let text = |text: &str| zeroize::Zeroizing::new(text.to_owned());
    let shapes = vec![
        Shape::Fill { area, radius: [1, 2, 3, 4], color },
        Shape::Outline { area, radius: 9, color },
        Shape::Text { x: 1, y: 2, size: 14, weight: Weight::Bold, color, within: area, text: text("labas, bob") },
        Shape::Icon { area, icon: Icon::Send, color },
        Shape::Ring { area, seed: [7; 8], color, lines: Some(color) },
        Shape::Cursor { x: 1, y: -1, height: 20 },
    ];
    let files = Some(FilesTo { chat: 7, name: text("bob"), strip: area });
    let to_window = [
        ToWindow::Show(Picture { number: 1, width: 900, height: 600, shapes, files, alone: Some(400) }),
        ToWindow::Wipe,
        ToWindow::PickFile,
        ToWindow::Copy(text("chatty3.x")),
        ToWindow::Alive,
    ];
    seeds.extend(to_window.iter().map(|message| message.encode().to_vec()));
    let key = |code, modifiers| FromWindow::Key(KeyEvent::new(code, modifiers));
    let from_window = [
        FromWindow::Size { width: 900, height: 600 },
        key(KeyCode::Char('l'), KeyModifiers::CONTROL),
        key(KeyCode::F(5), KeyModifiers::NONE),
        key(KeyCode::PageDown, KeyModifiers::SHIFT),
        FromWindow::Typed(text("ž")),
        FromWindow::Pasted(text("two\nlines")),
        FromWindow::Pointer { what: Pointer::Wheel(-120), x: -1, y: 5 },
        FromWindow::Pointer { what: Pointer::Pressed, x: 1, y: 5 },
        FromWindow::Front(true),
        FromWindow::Closed,
        FromWindow::Shown(1),
        FromWindow::Wiped,
        FromWindow::Alive,
    ];
    seeds.extend(from_window.iter().map(|message| message.encode().to_vec()));
    let photo = Look::Cleaned(chatty::clean::Kind::Png, 9);
    let window_asks = [
        WindowAsks::Pick,
        WindowAsks::Dropped { path: "/home/alice/me.jpg".into(), to: "bob".into() },
        WindowAsks::Used,
        WindowAsks::Send { id: 1, chat: 7 },
        WindowAsks::Leave { id: 1 },
    ];
    seeds.extend(window_asks.iter().map(|message| message.encode().to_vec()));
    let window_gets = [
        WindowGets::File { id: 1, name: "me.jpg".into(), size: 9, look: photo, agreed: false },
        WindowGets::Nothing,
        WindowGets::Refused { why: why() },
        WindowGets::Warning { why: why() },
        WindowGets::Over { why: why() },
    ];
    seeds.extend(window_gets.iter().map(|message| message.encode().to_vec()));
    seeds.push(Confirmed { id: 1, chat: 7, name: "me.jpg".into(), size: 9, look: Look::NoPhoto }.encode().to_vec());
    seeds.extend([Checks::Look { id: 1 }, Checks::Give { id: 1 }, Checks::Close { id: 1 }].map(|message| message.encode().to_vec()));
    for asked in [StartAsks::Guard(true), StartAsks::Profile { name: "work".into(), new: true }] {
        seeds.push(asked.encode().to_vec());
    }
    for said in [StartSays::Done { restarts: true }, StartSays::Not { why: why() }] {
        seeds.push(said.encode().to_vec());
    }
    fuzz("parts::wire", 0x5eed_0014, seeds, |input| {
        // As it is, and with its length put right, or little else would ever be read.
        let mut whole = input.to_vec();
        if let Some(body) = whole.len().checked_sub(HEADER) {
            whole[1..HEADER].copy_from_slice(&(body as u32).to_le_bytes());
        }
        for input in [input, &whole] {
            read::<ToNetwork>(input);
            read::<FromNetwork>(input);
            read::<ToLauncher>(input);
            read::<FromLauncher>(input);
            read::<NetworkAsks>(input);
            read::<NetworkGets>(input);
            read::<ToFiles>(input);
            read::<FromFiles>(input);
            read::<FileToSend>(input);
            read::<TorAsks>(input);
            read::<TorSays>(input);
            read::<KeyringAsks>(input);
            read::<KeyringSays>(input);
            read::<ClipboardAsks>(input);
            read::<ClipboardSays>(input);
            read::<EraseNow>(input);
            read::<Erased>(input);
            read::<Debugged>(input);
            read::<Looked>(input);
            read::<LockAsks>(input);
            read::<LockSays>(input);
            read::<ToWindow>(input);
            read::<FromWindow>(input);
            read::<WindowAsks>(input);
            read::<WindowGets>(input);
            read::<Confirmed>(input);
            read::<Checks>(input);
            read::<StartAsks>(input);
            read::<StartSays>(input);
        }
    });
}

/// What an attack left to say at the next start, mutated: any program of yours can write that file.
#[test]
fn notes_of_an_attack() {
    use chatty::integrity::note::Note;
    let seeds = [
        r#"{"version":1,"when":1798464000,"found":[["debugger","gdb, process 7"],["key",""]]}"#,
        r#"{"version":1,"when":-1,"found":[["part","the network part"],["access","\u001b[2J"]]}"#,
    ];
    seeds.iter().for_each(|seed| assert!(Note::parse(seed.as_bytes()).is_some()));
    fuzz("Note::parse", 0x5eed_0018, seeds.map(|seed| seed.as_bytes().to_vec()).to_vec(), |input| {
        let Some(note) = Note::parse(input) else { return };
        assert_eq!(Note::parse(note.text().as_bytes()).as_ref(), Some(&note));
        let said = note.to_string();
        assert!(said.lines().count() <= 12 && said.len() < 16 * 1024, "{said}");
        assert!(said.chars().all(|c| c == '\n' || !c.is_control()), "{said:?}");
    });
}

#[test]
fn key_files_and_recovery_codes() {
    use chatty::crypto::{DeviceKey, KeyFile, SCRYPT_LOG_N_MIN};
    use chatty::vault::RecoveryCode;
    let (identity, code) = (Identity::generate(), RecoveryCode::generate());
    let device = DeviceKey::generate(&code).unwrap();
    let seeds = [None, Some(&device)].map(|device| identity.export(b"pw", device, SCRYPT_LOG_N_MIN).unwrap());
    fuzz("KeyFile::parse", 0x5eed_0016, seeds.to_vec(), |input| {
        if let Some(tie) = KeyFile::parse(input).ok().as_ref().and_then(KeyFile::tie) {
            let _ = DeviceKey::recover(tie, &code);
        }
    });
    fuzz("RecoveryCode::parse", 0x5eed_0017, vec![code.text().as_bytes().to_vec()], |input| {
        if let Ok(Ok(read)) = std::str::from_utf8(input).map(RecoveryCode::parse) {
            assert_eq!(RecoveryCode::parse(&read.text()).unwrap(), read);
        }
    });
}

/// What a terminal sends, mutated: whatever it is, each byte is used once, and a paste holds no more than was sent.
#[test]
fn keys_from_a_terminal() {
    use secret_input::{line_from, Event, KeyCode, Parser};
    let seeds = [
        "labas ą😀\r",
        "\x1b[A\x1bOB\x1b[1;5C\x1b[3~\x1b[24;2~\x1b[27u",
        "\x1b[<0;20;10M\x1b[<0;20;10m\x1b[32;30;40M\x1b[M !!\x1b[I\x1b[O",
        "\x1b[200~pasted ž\r\n\x1b[A\x1b[201~after",
        "\x1b\x1b[[A\x1b[12;40R\x1b[1;1:3A",
    ];
    fuzz("Parser", 15, seeds.map(|seed| seed.as_bytes().to_vec()).to_vec(), |data| {
        let mut parser = Parser::new();
        let (mut events, mut pasted) = (0, 0);
        for bytes in data.chunks(data.len() / 3 + 1) {
            parser.push(bytes);
            while let Some(event) = parser.next_event().or_else(|| parser.take_esc()) {
                events += 1;
                if let Event::Paste(text) = event {
                    pasted += text.chars().count();
                }
            }
        }
        assert!(events <= data.len() && pasted <= data.len(), "{events} events of {} bytes", data.len());
        // Whatever came before, it still hears you (unless it is within a paste, which has to end first).
        parser.push(b"\x1b[201~\x1b[201~");
        parser.push(&[b'~'; 80]);
        parser.push(b"\r");
        let last = std::iter::from_fn(|| parser.next_event()).last();
        assert!(matches!(last, Some(Event::Key(key)) if key.code == KeyCode::Enter), "{last:?}");
    });
    fuzz("line_from", 16, vec![b"a passphrase\r\nanother\n".to_vec(), "ą\n".repeat(20).into_bytes()], |mut data| {
        let whole = data;
        let line = line_from(&mut data, 16);
        let first = whole.split(|byte| *byte == b'\n').next().unwrap();
        let first = first.strip_suffix(b"\r").unwrap_or(first);
        match line {
            Ok(Some(line)) => assert!(line.as_bytes() == first && line.len() <= 16),
            Ok(None) => assert!(whole.is_empty()),
            Err(_) => assert!(first.len() > 16 || std::str::from_utf8(first).is_err()),
        }
    });
}

#[test]
fn lines_kept_by_the_window() {
    let line = Line::new(vec![(Style::Time, "[20:15] ".into()), (Style::Sender, "bob".into()), (Style::Plain, ": hi ž".into())]);
    let seeds = [line, notice("WARNING: look out"), Line::plain("")].map(|line| line.to_bytes().to_vec());
    fuzz("lines kept by the window", 29, seeds.to_vec(), |data| {
        if let Some(line) = Line::from_bytes(data) {
            assert_eq!(*line.to_bytes(), data);
        }
    });
}

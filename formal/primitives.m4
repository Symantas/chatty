m4_changequote([[,]])m4_dnl
(* The primitives, as symbols: each does what it promises and nothing else.
   What that leaves out is in README.md. *)

free net: channel.                     (* anyone reads, changes, drops and replays *)
const v4, v5, ok, refused: bitstring.

(* Ed25519. Whoever has a signature reads what it signs and whose it is: more
   than the real one gives away, so hiding a signer cannot rest on that. *)
type skey.
type pkey.
fun pk(skey): pkey.
fun sign(skey, bitstring): bitstring.
reduc forall k: skey, m: bitstring; verify(pk(k), sign(k, m), m) = true.
reduc forall k: skey, m: bitstring; signed(sign(k, m)) = m.
reduc forall k: skey, m: bitstring; signer(sign(k, m)) = pk(k).

(* ML-KEM-768. A ciphertext for another key gives a secret that means nothing
   (implicit rejection), not an error. *)
type dkey.
type ekey.
type coins.
fun ek(dkey): ekey.
fun encap(ekey, coins): bitstring.
fun kem_secret(ekey, coins): bitstring.
fun junk(dkey, bitstring): bitstring.
fun decap(dkey, bitstring): bitstring
reduc forall d: dkey, r: coins; decap(d, encap(ek(d), r)) = kem_secret(ek(d), r)
otherwise forall d: dkey, c: bitstring; decap(d, c) = junk(d, c).

(* SHA-256, HMAC and HKDF *)
fun hash(bitstring): bitstring.
fun mac(bitstring, bitstring): bitstring.
fun kdf(bitstring, bitstring): bitstring.

(* ChaCha20-Poly1305, or the record layer of TLS *)
fun seal(bitstring, bitstring): bitstring.
reduc forall k: bitstring, m: bitstring; open(k, seal(k, m)) = m.

(* The helper key: what an identity key says of it, and for which day. Whoever
   checks it knows whose it should be, and what day it is. Clocks agree here. *)
type day.
const today, another_day: day.
const helps: bitstring.
letfun certificate(identity: skey, helper: skey, when: day) =
  (pk(helper), when, sign(identity, (helps, pk(identity), pk(helper), when))).
(* CHECKED(identity, certificate, name): go on with the helper key as `name` *)
m4_define([[CHECKED]], [[let ($3: pkey, m4_ifdef([[NO_TIME]], [[$3_when: day]], [[=today]]), $3_sig: bitstring) = $2 in
  if verify($1, $3_sig, (helps, $1, $3, m4_ifdef([[NO_TIME]], [[$3_when]], [[today]]))) then]])m4_dnl

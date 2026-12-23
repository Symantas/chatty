m4_include(primitives.m4)
(* The handshake v4 between friends, with the relay between them the attacker.
   BROKEN_X25519 and BROKEN_KEM hand it the ephemeral secrets of that part. *)

(* X25519 *)
type scalar.
type point.
const g: point.
fun dh(point, scalar): point.
equation forall x: scalar, y: scalar; dh(dh(g, x), y) = dh(dh(g, y), x).
fun bytes(point): bitstring [data].

const init, reply, confirm, session: bitstring.
m4_define([[VERSION]], [[m4_ifdef([[SAME_DOMAIN]], [[v3]], [[v4]])]])m4_dnl
m4_define([[IF_KEM]], [[m4_ifdef([[KEM_UNSIGNED]], [[ok]], [[$1]])]])m4_dnl
letfun h_init(xa: point, ea: ekey) = hash((init, xa, IF_KEM(ea))).
letfun h_reply(hi: bitstring, xb: point, ct: bitstring) = hash((reply, hi, xb, IF_KEM(ct))).
(* relay, both names, both keys: the sender's first *)
letfun context(relay: bitstring, n1: bitstring, n2: bitstring, k1: pkey, k2: pkey) =
  m4_ifdef([[NO_CONTEXT]], [[ok]], [[(relay, n1, n2, k1, k2)]]).
(* the context is the initiator's view, as in the code *)
letfun session_keys(cx: bitstring, xa: point, ea: ekey, xb: point, ct: bitstring, sk: bitstring, sx: point) =
  kdf(hash((session, v4, cx, xa, ea, xb, ct)), m4_ifdef([[NO_KEM_IN_KEYS]], [[bytes(sx)]], [[(sk, bytes(sx))]])).
letfun chain(k: bitstring, which: bitstring) = kdf(k, which).

(* relay, names, keys, xA, ekA, xB, ct, session keys: initiator's first *)
event Started(bitstring, bitstring, bitstring, pkey, pkey, point, ekey).
event Answered(bitstring, bitstring, bitstring, pkey, pkey, point, ekey, point, bitstring, bitstring).
event InstalledA(bitstring, bitstring, bitstring, pkey, pkey, point, ekey, point, bitstring, bitstring).
event InstalledB(bitstring, bitstring, bitstring, pkey, pkey, point, ekey, point, bitstring, bitstring).
event Attackers(pkey).

free a_name, b_name, test: bitstring.
free secret_a, secret_b: bitstring [private].

(* `honest`: the peer is an honest friend, so what is sent must stay secret. *)
let Initiator(sa: skey, na: bitstring, b: pkey, nb: bitstring, honest: bool) =
  in(net, relay: bitstring);
  new x: scalar; new d: dkey;
  let xa = dh(g, x) in let ea = ek(d) in
m4_ifdef([[BROKEN_X25519]], [[  out(net, x);]])
m4_ifdef([[BROKEN_KEM]], [[  out(net, d);]])
  let cx = context(relay, na, nb, pk(sa), b) in
  event Started(relay, na, nb, pk(sa), b, xa, ea);
  out(net, (xa, ea, sign(sa, (VERSION, init, cx, h_init(xa, ea)))));
  in(net, (xb: point, ct: bitstring, hi: bitstring, s: bitstring));
  if verify(b, s, (VERSION, reply, context(relay, nb, na, b, pk(sa)), m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), h_reply(m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), xb, ct))) then
  if hi = h_init(xa, ea) then
  let k = session_keys(cx, xa, ea, xb, ct, decap(d, ct), dh(xb, x)) in
  event InstalledA(relay, na, nb, pk(sa), b, xa, ea, xb, ct, k);
  out(net, sign(sa, (VERSION, confirm, cx, hi, h_reply(m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), xb, ct))));
  if honest then out(net, seal(chain(k, init), secret_a)).

let Responder(sb: skey, nb: bitstring, a: pkey, na: bitstring, honest: bool) =
  in(net, relay: bitstring);
  in(net, (xa: point, ea: ekey, s: bitstring));
  let cx = context(relay, na, nb, a, pk(sb)) in
  let hi = h_init(xa, ea) in
  if verify(a, s, (VERSION, init, cx, hi)) then
  new y: scalar; new r: coins;
  let xb = dh(g, y) in let ct = encap(ea, r) in
m4_ifdef([[BROKEN_X25519]], [[  out(net, y);]])
m4_ifdef([[BROKEN_KEM]], [[  out(net, r);]])
  let hr = h_reply(m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), xb, ct) in
  let k = session_keys(cx, xa, ea, xb, ct, kem_secret(ea, r), dh(xa, y)) in
  event Answered(relay, na, nb, a, pk(sb), xa, ea, xb, ct, k);
  out(net, (xb, ct, hi, sign(sb, (VERSION, reply, context(relay, nb, na, pk(sb), a), m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), hr))));
m4_ifdef([[NO_CONFIRM]], [[]], [[  in(net, sc: bitstring);
  if verify(a, sc, (VERSION, confirm, cx, hi, hr)) then]])
  event InstalledB(relay, na, nb, a, pk(sb), xa, ea, xb, ct, k);
  if honest then out(net, seal(chain(k, reply), secret_b)).

(* The same identity keys signed for older versions: whatever anyone likes. *)
m4_ifdef([[SAME_DOMAIN]],
[[let OlderVersion(s: skey) = in(net, (cx: bitstring, hi: bitstring, h: bitstring)); out(net, sign(s, (v3, reply, cx, hi, h)))]],
[[let OlderVersion(s: skey) = in(net, m: bitstring); out(net, sign(s, (v3, m)))]]).

(*@ a_secret_forever *)
query attacker(secret_a).
(*@ b_secret_forever *)
query attacker(secret_b).
(*@ a_agrees *)
query relay: bitstring, na: bitstring, nb: bitstring, a: pkey, b: pkey, xa: point, ea: ekey, xb: point, ct: bitstring, k: bitstring;
  inj-event(InstalledA(relay, na, nb, a, b, xa, ea, xb, ct, k)) ==> inj-event(Answered(relay, na, nb, a, b, xa, ea, xb, ct, k)) || event(Attackers(b)).
(*@ b_agrees *)
query relay: bitstring, na: bitstring, nb: bitstring, a: pkey, b: pkey, xa: point, ea: ekey, xb: point, ct: bitstring, k: bitstring;
  inj-event(InstalledB(relay, na, nb, a, b, xa, ea, xb, ct, k)) ==> inj-event(InstalledA(relay, na, nb, a, b, xa, ea, xb, ct, k)) || event(Attackers(a)).
(*@ can_complete *)
query relay: bitstring, na: bitstring, nb: bitstring, a: pkey, b: pkey, xa: point, ea: ekey, xb: point, ct: bitstring, k: bitstring;
  event(InstalledB(relay, na, nb, a, b, xa, ea, xb, ct, k)) && event(InstalledA(relay, na, nb, a, b, xa, ea, xb, ct, k)).

process
  new sa: skey; new sb: skey; new sm: skey;
  event Attackers(pk(sm));
  out(net, (pk(sa), pk(sb), sm));
  (* Each of the two friends both starts and answers, with the other and with
     a friend who is the attacker, under any name the attacker likes. *)
  ( !Initiator(sa, a_name, pk(sb), b_name, true) | !Responder(sb, b_name, pk(sa), a_name, true)
  | !Initiator(sb, b_name, pk(sa), a_name, true) | !Responder(sa, a_name, pk(sb), b_name, true)
  | !(in(net, n: bitstring); Initiator(sa, a_name, pk(sm), n, false)) | !(in(net, n: bitstring); Responder(sa, a_name, pk(sm), n, false))
  | !(in(net, n: bitstring); Initiator(sb, b_name, pk(sm), n, false)) | !(in(net, n: bitstring); Responder(sb, b_name, pk(sm), n, false))
  | !OlderVersion(sa) | !OlderVersion(sb)
  | phase 1; out(net, (sa, sb)) )

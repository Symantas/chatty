m4_include(primitives.m4)
(* The handshake v5 between friends, with the relay between them the attacker. It
   has everyone's helper key of another day.
   BROKEN_X25519 and BROKEN_KEM hand it the ephemeral secrets of that part. *)

(* X25519 *)
type scalar.
type point.
const g: point.
fun dh(point, scalar): point.
equation forall x: scalar, y: scalar; dh(dh(g, x), y) = dh(dh(g, y), x).
fun bytes(point): bitstring [data].

const init, reply, confirm, session: bitstring.
m4_define([[IF_KEM]], [[m4_ifdef([[KEM_UNSIGNED]], [[ok]], [[$1]])]])m4_dnl
letfun h_init(xa: point, ea: ekey) = hash((init, xa, IF_KEM(ea))).
letfun h_reply(hi: bitstring, xb: point, ct: bitstring) = hash((reply, hi, xb, IF_KEM(ct))).
(* relay, both names, both keys: the sender's first *)
letfun context(relay: bitstring, n1: bitstring, n2: bitstring, k1: pkey, k2: pkey) =
  m4_ifdef([[NO_CONTEXT]], [[ok]], [[(relay, n1, n2, k1, k2)]]).
(* the context is the initiator's view, as in the code *)
letfun session_keys(cx: bitstring, xa: point, ea: ekey, xb: point, ct: bitstring, sk: bitstring, sx: point) =
  kdf(hash((session, v5, cx, xa, ea, xb, ct)), m4_ifdef([[NO_KEM_IN_KEYS]], [[bytes(sx)]], [[(sk, bytes(sx))]])).
letfun chain(k: bitstring, which: bitstring) = kdf(k, which).

(* relay, names, keys, xA, ekA, xB, ct, session keys: initiator's first *)
event Started(bitstring, bitstring, bitstring, pkey, pkey, point, ekey).
event Answered(bitstring, bitstring, bitstring, pkey, pkey, point, ekey, point, bitstring, bitstring).
event InstalledA(bitstring, bitstring, bitstring, pkey, pkey, point, ekey, point, bitstring, bitstring).
event InstalledB(bitstring, bitstring, bitstring, pkey, pkey, point, ekey, point, bitstring, bitstring).
event Attackers(pkey).

free a_name, b_name, test: bitstring.
free secret_a, secret_b: bitstring [private].

(* What a chat has: the identity, a helper key and its certificate. With
   UNLOCKED_BETWEEN the initiator has another by the end of the handshake (and the
   two do nothing else, or ProVerif does not come to an end).
   `honest`: the peer is an honest friend, so what is sent must stay secret. *)
let Initiator(a: pkey, ha: skey, ca: bitstring, ha2: skey, ca2: bitstring, na: bitstring, b: pkey, nb: bitstring, honest: bool) =
  in(net, relay: bitstring);
  new x: scalar; new d: dkey;
  let xa = dh(g, x) in let ea = ek(d) in
m4_ifdef([[BROKEN_X25519]], [[  out(net, x);]])
m4_ifdef([[BROKEN_KEM]], [[  out(net, d);]])
  let cx = context(relay, na, nb, a, b) in
  event Started(relay, na, nb, a, b, xa, ea);
  out(net, (xa, ea, ca, sign(ha, (v5, init, cx, ca, h_init(xa, ea)))));
  in(net, (xb: point, ct: bitstring, hi: bitstring, cb: bitstring, s: bitstring));
  CHECKED(b, cb, hb)
  if verify(hb, s, (v5, reply, context(relay, nb, na, b, a), cb, m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), h_reply(m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), xb, ct))) then
  if hi = h_init(xa, ea) then
  let k = session_keys(cx, xa, ea, xb, ct, decap(d, ct), dh(xb, x)) in
  event InstalledA(relay, na, nb, a, b, xa, ea, xb, ct, k);
  out(net, (ca2, sign(ha2, (v5, confirm, cx, ca2, hi, h_reply(m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), xb, ct)))));
  if honest then out(net, seal(chain(k, init), secret_a)).

let Responder(b: pkey, hb: skey, cb: bitstring, nb: bitstring, a: pkey, na: bitstring, honest: bool) =
  in(net, relay: bitstring);
  in(net, (xa: point, ea: ekey, ca: bitstring, s: bitstring));
  let cx = context(relay, na, nb, a, b) in
  let hi = h_init(xa, ea) in
  CHECKED(a, ca, ha)
  if verify(ha, s, (v5, init, cx, ca, hi)) then
  new y: scalar; new r: coins;
  let xb = dh(g, y) in let ct = encap(ea, r) in
m4_ifdef([[BROKEN_X25519]], [[  out(net, y);]])
m4_ifdef([[BROKEN_KEM]], [[  out(net, r);]])
  let hr = h_reply(m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), xb, ct) in
  let k = session_keys(cx, xa, ea, xb, ct, kem_secret(ea, r), dh(xa, y)) in
  event Answered(relay, na, nb, a, b, xa, ea, xb, ct, k);
  out(net, (xb, ct, hi, cb, sign(hb, (v5, reply, context(relay, nb, na, b, a), cb, m4_ifdef([[NO_ANSWERS]], [[ok]], [[hi]]), hr))));
m4_ifdef([[NO_CONFIRM]], [[]], [[  in(net, (ca2: bitstring, sc: bitstring));
  CHECKED(a, ca2, ha2)
  if verify(ha2, sc, (v5, confirm, cx, ca2, hi, hr)) then]])
  event InstalledB(relay, na, nb, a, b, xa, ea, xb, ct, k);
  if honest then out(net, seal(chain(k, reply), secret_b)).

(* The same identity keys signed for older versions: whatever anyone likes. *)
m4_ifdef([[SAME_DOMAIN]],
[[let OlderVersion(s: skey) = in(net, (h: pkey, when: day)); out(net, sign(s, (helps, pk(s), h, when)))]],
[[let OlderVersion(s: skey) = in(net, m: bitstring); out(net, sign(s, (v4, m)))]]).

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
(*@ a_identity_unknown *)
query attacker(new sa) phase 0.
(*@ b_identity_unknown *)
query attacker(new sb) phase 0.
(*@ can_complete *)
query relay: bitstring, na: bitstring, nb: bitstring, a: pkey, b: pkey, xa: point, ea: ekey, xb: point, ct: bitstring, k: bitstring;
  event(InstalledB(relay, na, nb, a, b, xa, ea, xb, ct, k)) && event(InstalledA(relay, na, nb, a, b, xa, ea, xb, ct, k)).

process
  new sa: skey; new sb: skey; new sm: skey;
  event Attackers(pk(sm));
  out(net, (pk(sa), pk(sb), sm));
  new ha: skey; let ca = certificate(sa, ha, today) in
m4_ifdef([[UNLOCKED_BETWEEN]], [[  new ha2: skey;]], [[  let ha2 = ha in]])
  let ca2 = certificate(sa, ha2, today) in
  new hb: skey; let cb = certificate(sb, hb, today) in
  (* those of another day are stolen *)
  new old_a: skey; new old_b: skey;
  out(net, (old_a, certificate(sa, old_a, another_day), old_b, certificate(sb, old_b, another_day)));
m4_ifdef([[STOLEN_TODAY]], [[  out(net, (ha, ca, hb, cb));]])
m4_ifdef([[STOLEN_INITIATOR]], [[  out(net, (ha, ca, ha2, ca2));]])
m4_ifdef([[STOLEN_RESPONDER]], [[  out(net, (hb, cb));]])
  (* Each of the two friends both starts and answers, with the other and with
     a friend who is the attacker, under any name the attacker likes. *)
  ( !Initiator(pk(sa), ha, ca, ha2, ca2, a_name, pk(sb), b_name, true) | !Responder(pk(sb), hb, cb, b_name, pk(sa), a_name, true)
m4_ifdef([[UNLOCKED_BETWEEN]], [[]], [[  | !Initiator(pk(sb), hb, cb, hb, cb, b_name, pk(sa), a_name, true) | !Responder(pk(sa), ha, ca, a_name, pk(sb), b_name, true)
  | !(in(net, n: bitstring); Initiator(pk(sa), ha, ca, ha2, ca2, a_name, pk(sm), n, false))
  | !(in(net, n: bitstring); Responder(pk(sa), ha, ca, a_name, pk(sm), n, false))
  | !(in(net, n: bitstring); Initiator(pk(sb), hb, cb, hb, cb, b_name, pk(sm), n, false))
  | !(in(net, n: bitstring); Responder(pk(sb), hb, cb, b_name, pk(sm), n, false))]])
  | !OlderVersion(sa) | !OlderVersion(sb)
  | phase 1; out(net, (sa, sb, ha, ha2, hb)) )

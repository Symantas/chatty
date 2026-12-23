m4_include(primitives.m4)
(* TLS 1.3 with X25519MLKEM768 only, cut down to what login needs: a fresh key
   from both ends, signed with the certificate's key. A visitor accepts just the
   certificate in the invite. `channel_id` is the exporter's value. *)
const tls, to_inbox, to_visitor, exporter: bitstring.
letfun session_key(e: ekey, ct: bitstring, cert: pkey, shared: bitstring) = kdf(hash((tls, e, ct, cert)), shared).
letfun channel_id(k: bitstring) = kdf(k, exporter).
letfun inbox_key(k: bitstring) = kdf(k, to_inbox).
letfun visitor_key(k: bitstring) = kdf(k, to_visitor).

(* What is signed and authenticated in login v4 *)
const knock, by_owner, by_visitor: bitstring.
letfun knock_proof(o: pkey, nv: bitstring, id: bitstring, server: bitstring) = mac(hash((knock, o)), (nv, id, server)).
m4_define([[OWNER_SIGNS]], [[(by_owner, m4_ifdef([[NO_BINDING]], [[ok]], [[$1]]), $2, $3, $4)]])m4_dnl
m4_define([[VISITOR_SIGNS]], [[(by_visitor, m4_ifdef([[NO_BINDING]], [[ok]], [[$1]]), m4_ifdef([[NO_BINDING]], [[ok]], [[$2]]), $3, $4, m4_ifdef([[NO_BINDING]], [[ok]], [[$5]]), $6, $7)]])m4_dnl

event OwnerSigned(pkey, bitstring, bitstring, bitstring, bitstring).
event OwnerProven(pkey, pkey, bitstring, bitstring, bitstring, bitstring).
event VisitorShown(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event Admitted(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event Welcomed(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event Attackers(pkey).  (* a key the attacker holds *)
event Honest(pkey).

(* Dials the inbox with this address and certificate, to reach the owner of `o`. *)
let VisitorAt(sv: skey, name: bitstring, o: pkey, cert: pkey, server: bitstring) =
  new d: dkey;
  out(net, ek(d));
  in(net, (ct: bitstring, s: bitstring));
  if verify(cert, s, (tls, ek(d), ct)) then
  let k = session_key(ek(d), ct, cert, decap(d, ct)) in
  let id = channel_id(k) in
  new nv: bitstring;
  out(net, seal(inbox_key(k), (v4, nv, knock_proof(o, nv, id, server))));
  in(net, answer: bitstring);
  let (no: bitstring, =server, so: bitstring) = open(visitor_key(k), answer) in
m4_ifdef([[NO_OWNER_PROOF]], [[]], [[  if verify(o, so, OWNER_SIGNS(id, server, nv, no)) then]])
  event OwnerProven(o, pk(sv), id, server, nv, no);
  event VisitorShown(pk(sv), o, name, id, server, nv, no);
  out(net, seal(inbox_key(k), (name, pk(sv), sign(sv, VISITOR_SIGNS(id, server, nv, no, o, pk(sv), name)))));
  in(net, last: bitstring);
  if open(visitor_key(k), last) = ok then
  event Welcomed(pk(sv), o, name, id, server, nv, no).

(* The same with an invite whose address may be forged: the attacker names any. *)
let Visitor(sv: skey, name: bitstring, o: pkey) =
  in(net, (cert: pkey, server: bitstring)); VisitorAt(sv, name, o, cert, server).

(* An inbox. It lets in whoever proves a key: who is a contact is looked up after that. *)
let Inbox(so: skey, scert: skey, server: bitstring) =
  in(net, e: ekey);
  new r: coins;
  let ct = encap(e, r) in
  out(net, (ct, sign(scert, (tls, e, ct))));
  let k = session_key(e, ct, pk(scert), kem_secret(e, r)) in
  let id = channel_id(k) in
  in(net, hello: bitstring);
  let (=v4, nv: bitstring, p: bitstring) = open(inbox_key(k), hello) in
m4_ifdef([[NO_KNOCK]], [[]], [[  if p <> knock_proof(pk(so), nv, id, server) then out(net, seal(visitor_key(k), refused)) else]])
  new no: bitstring;
  event OwnerSigned(pk(so), id, server, nv, no);
  out(net, seal(visitor_key(k), (no, server, sign(so, OWNER_SIGNS(id, server, nv, no)))));
  in(net, auth: bitstring);
  let (name: bitstring, v: pkey, sv: bitstring) = open(inbox_key(k), auth) in
  if verify(v, sv, VISITOR_SIGNS(id, server, nv, no, pk(so), v, name)) then
  event Admitted(pk(so), v, name, id, server, nv, no);
  out(net, seal(visitor_key(k), ok)).

(* Everyone's key also signed for the older versions: whatever anyone likes. *)
let OlderVersion(s: skey) = in(net, m: bitstring); out(net, sign(s, (v3, m))).

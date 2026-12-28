m4_include(primitives.m4)
(* TLS 1.3 with X25519MLKEM768 only, cut down to what login needs: a fresh key
   from both ends, signed with the certificate's key. A visitor accepts just the
   certificate in the invite. `channel_id` is the exporter's value. *)
const tls, to_inbox, to_visitor, exporter: bitstring.
letfun session_key(e: ekey, ct: bitstring, cert: pkey, shared: bitstring) = kdf(hash((tls, e, ct, cert)), shared).
letfun channel_id(k: bitstring) = kdf(k, exporter).
letfun inbox_key(k: bitstring) = kdf(k, to_inbox).
letfun visitor_key(k: bitstring) = kdf(k, to_visitor).

(* What is signed and authenticated in login v5 *)
const knock, by_owner, by_visitor: bitstring.
letfun knock_proof(o: pkey, nv: bitstring, id: bitstring, server: bitstring) = mac(hash((knock, o)), (nv, id, server)).
m4_define([[OWNER_SIGNS]], [[(by_owner, m4_ifdef([[NO_BINDING]], [[ok]], [[$1]]), $2, $3, $4, m4_ifdef([[NO_BINDING]], [[ok]], [[$5]]), $6)]])m4_dnl
m4_define([[SECOND]], [[m4_ifdef([[RENEWED]], [[$1]])]])m4_dnl
m4_define([[VISITOR_SIGNS]], [[(by_visitor, m4_ifdef([[NO_BINDING]], [[ok]], [[$1]]), m4_ifdef([[NO_BINDING]], [[ok]], [[$2]]), $3, $4, m4_ifdef([[NO_BINDING]], [[ok]], [[$5]]), $6, $7, $8)]])m4_dnl

event OwnerSigned(pkey, bitstring, bitstring, bitstring, bitstring).
event OwnerProven(pkey, pkey, bitstring, bitstring, bitstring, bitstring).
event VisitorShown(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event Admitted(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event Welcomed(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event VisitorRenewed(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring, bitstring).
event OwnerRenewed(pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event VisitorSignedBy(pkey, pkey, bitstring, bitstring, bitstring, bitstring, bitstring, bitstring).
event OwnerSignedBy(pkey, bitstring, bitstring, bitstring, bitstring, bitstring).
event Attackers(pkey).  (* a key the attacker holds *)
event Honest(pkey).

(* A friend's or an owner's keys as a chat has them: the identity, the helper key
   and its certificate. The identity key itself is not needed any more.

   With RENEWED each has two helper keys, and once logged in signs the same login again with the second.

   Dials the inbox with this address and certificate, to reach the owner of `o`. *)
let VisitorAt(v: pkey, hv: skey, cv: bitstring, SECOND([[hv2: skey, cv2: bitstring, ]])name: bitstring, o: pkey, cert: pkey, server: bitstring) =
  new d: dkey;
  out(net, ek(d));
  in(net, (ct: bitstring, s: bitstring));
  if verify(cert, s, (tls, ek(d), ct)) then
  let k = session_key(ek(d), ct, cert, decap(d, ct)) in
  let id = channel_id(k) in
  new nv: bitstring;
  out(net, seal(inbox_key(k), (v5, nv, knock_proof(o, nv, id, server))));
  in(net, answer: bitstring);
  let (no: bitstring, =server, co: bitstring, so: bitstring) = open(visitor_key(k), answer) in
m4_ifdef([[NO_OWNER_PROOF]], [[]], [[  CHECKED(o, co, ho)
  if verify(ho, so, OWNER_SIGNS(id, server, nv, no, o, co)) then]])
  event OwnerProven(o, v, id, server, nv, no);
  event VisitorShown(v, o, name, id, server, nv, no);
  SECOND([[event VisitorSignedBy(v, o, name, id, server, nv, no, cv);]])
  out(net, seal(inbox_key(k), (name, v, cv, sign(hv, VISITOR_SIGNS(id, server, nv, no, o, v, name, cv)))));
  in(net, last: bitstring);
  if open(visitor_key(k), last) = ok then
  event Welcomed(v, o, name, id, server, nv, no)SECOND([[;
  ( ( event VisitorSignedBy(v, o, name, id, server, nv, no, cv2);
      out(net, seal(inbox_key(k), (name, v, cv2, sign(hv2, VISITOR_SIGNS(id, server, nv, no, o, v, name, cv2))))) )
  | ( in(net, again: bitstring);
      let (=no, =server, co2: bitstring, so2: bitstring) = open(visitor_key(k), again) in
      CHECKED(o, co2, ho2)
      if verify(ho2, so2, OWNER_SIGNS(id, server, nv, no, o, co2)) then
      event OwnerRenewed(o, id, server, nv, no, co2) ) )]]).

(* The same with an invite whose address may be forged: the attacker names any. *)
let Visitor(v: pkey, hv: skey, cv: bitstring, SECOND([[hv2: skey, cv2: bitstring, ]])name: bitstring, o: pkey) =
  in(net, (cert: pkey, server: bitstring)); VisitorAt(v, hv, cv, SECOND([[hv2, cv2, ]])name, o, cert, server).

(* An inbox. It lets in whoever proves a key: who is a contact is looked up after that. *)
let Inbox(o: pkey, ho: skey, co: bitstring, SECOND([[ho2: skey, co2: bitstring, ]])scert: skey, server: bitstring) =
  in(net, e: ekey);
  new r: coins;
  let ct = encap(e, r) in
  out(net, (ct, sign(scert, (tls, e, ct))));
  let k = session_key(e, ct, pk(scert), kem_secret(e, r)) in
  let id = channel_id(k) in
  in(net, hello: bitstring);
  let (=v5, nv: bitstring, p: bitstring) = open(inbox_key(k), hello) in
m4_ifdef([[NO_KNOCK]], [[]], [[  if p <> knock_proof(o, nv, id, server) then out(net, seal(visitor_key(k), refused)) else]])
  new no: bitstring;
  event OwnerSigned(o, id, server, nv, no);
  SECOND([[event OwnerSignedBy(o, id, server, nv, no, co);]])
  out(net, seal(visitor_key(k), (no, server, co, sign(ho, OWNER_SIGNS(id, server, nv, no, o, co)))));
  in(net, auth: bitstring);
  let (name: bitstring, v: pkey, cv: bitstring, sv: bitstring) = open(inbox_key(k), auth) in
  CHECKED(v, cv, hv)
  if verify(hv, sv, VISITOR_SIGNS(id, server, nv, no, o, v, name, cv)) then
  event Admitted(o, v, name, id, server, nv, no);
  out(net, seal(visitor_key(k), ok))SECOND([[;
  ( ( event OwnerSignedBy(o, id, server, nv, no, co2);
      out(net, seal(visitor_key(k), (no, server, co2, sign(ho2, OWNER_SIGNS(id, server, nv, no, o, co2))))) )
  | ( in(net, again: bitstring);
      let (=name, =v, cv2: bitstring, sv2: bitstring) = open(inbox_key(k), again) in
      CHECKED(v, cv2, hv2)
      if verify(hv2, sv2, VISITOR_SIGNS(id, server, nv, no, o, v, name, cv2)) then
      event VisitorRenewed(o, v, name, id, server, nv, no, cv2) ) )]]).

(* Everyone's identity key also signed for the older versions: whatever anyone likes. *)
let OlderVersion(s: skey) = in(net, m: bitstring); out(net, sign(s, (v4, m))).

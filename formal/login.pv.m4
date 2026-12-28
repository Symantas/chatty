m4_include(tls.m4)
(* Login v5: who gets in, and that a login cannot be passed on. The attacker is
   the network, has contacts' identities of its own, runs inboxes, forges
   invites, has everyone's helper key of another day, and gets every key once the
   logins are over. *)
free owner_name, visitor_name: bitstring.
free hidden_name: bitstring [private].
free hidden_owner: skey [private].

(*@ admitted *)
query o: pkey, v: pkey, n: bitstring, id: bitstring, s: bitstring, a: bitstring, b: bitstring;
  inj-event(Admitted(o, v, n, id, s, a, b)) && event(Honest(v)) ==> inj-event(VisitorShown(v, o, n, id, s, a, b)).
(*@ welcomed *)
query o: pkey, v: pkey, n: bitstring, id: bitstring, s: bitstring, a: bitstring, b: bitstring;
  inj-event(Welcomed(v, o, n, id, s, a, b)) ==> inj-event(Admitted(o, v, n, id, s, a, b)) || event(Attackers(o)).
(*@ owner_proven *)
query o: pkey, v: pkey, id: bitstring, s: bitstring, a: bitstring, b: bitstring;
  inj-event(OwnerProven(o, v, id, s, a, b)) ==> inj-event(OwnerSigned(o, id, s, a, b)) || event(Attackers(o)).
(*@ visitor_name_secret_forever *)
query attacker(hidden_name).
(*@ owner_key_unknown_without_invite *)
query attacker(pk(hidden_owner)).
(*@ owner_identity_unknown *)
query attacker(new so) phase 0.
(*@ visitor_identity_unknown *)
query attacker(new sv) phase 0.
m4_ifdef([[RENEWED]], [[(*@ visitor_renews *)
query o: pkey, v: pkey, n: bitstring, id: bitstring, s: bitstring, a: bitstring, b: bitstring, c: bitstring;
  event(VisitorRenewed(o, v, n, id, s, a, b, c)) && event(Honest(v)) ==> event(VisitorSignedBy(v, o, n, id, s, a, b, c)).
(*@ owner_renews *)
query o: pkey, v: pkey, id: bitstring, s: bitstring, a: bitstring, b: bitstring, c: bitstring;
  event(OwnerRenewed(o, id, s, a, b, c)) ==> event(OwnerSignedBy(o, id, s, a, b, c)) || event(Attackers(o)).
(*@ can_renew *)
query o: pkey, v: pkey, n: bitstring, id: bitstring, s: bitstring, a: bitstring, b: bitstring, c1: bitstring, c2: bitstring, d1: bitstring, d2: bitstring;
  event(VisitorSignedBy(v, o, n, id, s, a, b, c1)) && event(VisitorRenewed(o, v, n, id, s, a, b, c2))
  && event(OwnerSignedBy(o, id, s, a, b, d1)) && event(OwnerRenewed(o, id, s, a, b, d2)) ==> c1 = c2 || d1 = d2.
]])(*@ can_complete *)
query o: pkey, v: pkey, id: bitstring, s: bitstring, a: bitstring, b: bitstring; event(Welcomed(v, o, hidden_name, id, s, a, b)).

process
  new so: skey; new sv: skey; new sh: skey; new sc: skey; new server: bitstring; new sa: skey;
  new hc: skey; new hidden_server: bitstring;
  event Attackers(pk(sa)); event Honest(pk(sv)); event Honest(pk(sh));
  out(net, (sa, pk(so), pk(sv), pk(sh), pk(sc), server, pk(hc), hidden_server));
  new ho: skey; let co = certificate(so, ho, today) in
  new hv: skey; let cv = certificate(sv, hv, today) in
  new hh: skey; let ch = certificate(sh, hh, today) in
  new hw: skey; let cw = certificate(hidden_owner, hw, today) in
SECOND([[  (* and the helper keys that they have next *)
  new ho2: skey; let co2 = certificate(so, ho2, today) in
  new hv2: skey; let cv2 = certificate(sv, hv2, today) in
  new hh2: skey; let ch2 = certificate(sh, hh2, today) in
  new hw2: skey; let cw2 = certificate(hidden_owner, hw2, today) in
]])  (* those of another day are stolen *)
  new old_o: skey; new old_v: skey; new old_h: skey;
  out(net, (old_o, certificate(so, old_o, another_day), old_v, certificate(sv, old_v, another_day)));
  out(net, (old_h, certificate(sh, old_h, another_day)));
m4_ifdef([[STOLEN_TODAY]], [[  out(net, (ho, co, hv, cv));]])
m4_ifdef([[STOLEN_OWNER]], [[  out(net, (ho, co));]])
m4_ifdef([[STOLEN_VISITOR]], [[  out(net, (hv, cv));]])
  ( !Inbox(pk(so), ho, co, SECOND([[ho2, co2, ]])sc, server)
  | !Visitor(pk(sv), hv, cv, SECOND([[hv2, cv2, ]])visitor_name, pk(so))
  | !Visitor(pk(sv), hv, cv, SECOND([[hv2, cv2, ]])visitor_name, pk(sa))     (* a friend who may be dishonest *)
  | !Visitor(pk(sh), hh, ch, SECOND([[hh2, ch2, ]])hidden_name, pk(so))      (* one whose name must stay secret *)
  (* an owner whose address is known, but whose key only friends have *)
  | !Inbox(pk(hidden_owner), hw, cw, SECOND([[hw2, cw2, ]])hc, hidden_server) | !Visitor(pk(sv), hv, cv, SECOND([[hv2, cv2, ]])visitor_name, pk(hidden_owner))
  | !OlderVersion(so) | !OlderVersion(sv) | !OlderVersion(sh)
  | phase 1; out(net, (so, sv, sh, sc, hc, ho, hv, hh, hw))SECOND([[; out(net, (ho2, hv2, hh2, hw2))]]) )

m4_include(tls.m4)
(* Login v4: who gets in, and that a login cannot be passed on. The attacker is
   the network, has contacts' identities of its own, runs inboxes, forges
   invites, and gets every long-term key once the logins are over. *)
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
(*@ can_complete *)
query o: pkey, v: pkey, id: bitstring, s: bitstring, a: bitstring, b: bitstring; event(Welcomed(v, o, hidden_name, id, s, a, b)).

process
  new so: skey; new sv: skey; new sh: skey; new sc: skey; new server: bitstring; new sa: skey;
  new hc: skey; new hidden_server: bitstring;
  event Attackers(pk(sa)); event Honest(pk(sv)); event Honest(pk(sh));
  out(net, (sa, pk(so), pk(sv), pk(sh), pk(sc), server, pk(hc), hidden_server));
  ( !Inbox(so, sc, server)
  | !Visitor(sv, visitor_name, pk(so))
  | !Visitor(sv, visitor_name, pk(sa))     (* a friend who may be dishonest *)
  | !Visitor(sh, hidden_name, pk(so))      (* one whose name must stay secret *)
  (* an owner whose address is known, but whose key only friends have *)
  | !Inbox(hidden_owner, hc, hidden_server) | !Visitor(sv, visitor_name, pk(hidden_owner))
  | !OlderVersion(so) | !OlderVersion(sv) | !OlderVersion(sh)
  | phase 1; out(net, (so, sv, sh, sc, hc)) )

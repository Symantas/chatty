m4_include(tls.m4)
(* Which of two people logs in: the attacker cannot tell, though it knows both,
   and the owner, and may have forged the invite. *)
free name1, name2: bitstring.
(*@ visitor_hidden *)
process
  new so: skey; new s1: skey; new s2: skey; new sc: skey; new server: bitstring;
  out(net, (pk(so), pk(s1), pk(s2), pk(sc), server));
  new ho: skey; new h1: skey; new h2: skey;
  let co = certificate(so, ho, today) in
  let cv = choice[certificate(s1, h1, today), certificate(s2, h2, today)] in
  ( !Inbox(pk(so), ho, co, sc, server)
  | !Visitor(pk(choice[s1, s2]), choice[h1, h2], cv, choice[name1, name2], pk(so)) )

m4_include(tls.m4)
(* Whether two addresses are the same person's: someone who has both, but no
   invite to them (so not the owner's key), cannot tell, even as friends log in. The friends
   dial the address they were given: whoever could change it in an invite has
   seen the invite, and so has the key. *)
free name: bitstring.
(*@ owner_hidden *)
process
  new s1: skey; new s2: skey; new sv: skey; new c1: skey; new c2: skey; new server1: bitstring; new server2: bitstring;
  out(net, (pk(c1), server1, pk(c2), server2));
  new h1: skey; new h2: skey; new hv: skey;
  let k1 = certificate(s1, h1, today) in let k2 = certificate(choice[s1, s2], choice[h1, h2], today) in
  let cv = certificate(sv, hv, today) in
  ( !Inbox(pk(s1), h1, k1, c1, server1) | !VisitorAt(pk(sv), hv, cv, name, pk(s1), pk(c1), server1)
  | !Inbox(pk(choice[s1, s2]), choice[h1, h2], k2, c2, server2)
  | !VisitorAt(pk(sv), hv, cv, name, pk(choice[s1, s2]), pk(c2), server2) )

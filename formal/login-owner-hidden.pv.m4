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
  ( !Inbox(s1, c1, server1) | !VisitorAt(sv, name, pk(s1), pk(c1), server1)
  | !Inbox(choice[s1, s2], c2, server2) | !VisitorAt(sv, name, pk(choice[s1, s2]), pk(c2), server2) )

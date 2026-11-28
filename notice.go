package main

import bolt "go.etcd.io/bbolt"

func(s *Server)getNotice()(Notice,error){
 var n Notice
 err:=s.store.db.View(func(tx *bolt.Tx)error{m:=tx.Bucket(metaB);n.Epoch=string(m.Get([]byte("epoch")));n.Seq=number(m.Get([]byte("seq")));return nil})
 return n,err
}

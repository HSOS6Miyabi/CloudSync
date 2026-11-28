package main

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/binary"
 "encoding/hex"
 "errors"
 "fmt"
 "io/fs"
 "net/http"
 "net/url"
 "strconv"

 bolt "go.etcd.io/bbolt"
)

var (
 summariesB=[]byte("summaries")
 remoteSummariesB=[]byte("remoteSummaries")
 rangeIndexB=[]byte("rangeIndex")
)
type Summary struct{Count uint64;Hash [32]byte}
type RangeReply struct{Epoch string;Seq uint64;Prefix string;Children map[string]Summary;Entries map[string]Entry}
func prefixOf(p string)[2]byte{h:=sha256.Sum256([]byte(p));return [2]byte{h[0],h[1]}}
func entryHash(p string,e Entry)[32]byte{
 h:=sha256.New();h.Write([]byte(p));h.Write([]byte{0});h.Write(canonical(e));var a [32]byte;copy(a[:],h.Sum(nil));return a
}
func summaryRead(b *bolt.Bucket,k []byte)(Summary,error){
 var s Summary;v:=b.Get(k);if v==nil{return s,nil};if len(v)!=40{return s,fmt.Errorf("invalid summary record")}
 s.Count=binary.BigEndian.Uint64(v[:8]);copy(s.Hash[:],v[8:]);return s,nil
}
func summaryWrite(b *bolt.Bucket,k []byte,s Summary)error{
 if s.Count==0{if s.Hash!=([32]byte{}){return fmt.Errorf("nonempty digest for empty range")};return b.Delete(k)}
 var a [40]byte;binary.BigEndian.PutUint64(a[:8],s.Count);copy(a[8:],s.Hash[:]);return b.Put(k,a[:])
}
func updateSummary(b *bolt.Bucket,p string,old,next Entry)error{
 if old.Kind!=""&&next.Kind!=""&&bytes.Equal(canonical(old),canonical(next)){return nil}
 pre:=prefixOf(p)
 var a,z [32]byte
 if old.Kind!=""{a=entryHash(p,old)};if next.Kind!=""{z=entryHash(p,next)}
 for i:=1;i<=2;i++{
  k:=pre[:i];s,err:=summaryRead(b,k);if err!=nil{return err}
  if old.Kind!=""{if s.Count==0{return fmt.Errorf("summary underflow")};s.Count--}
  if next.Kind!=""{s.Count++}
  for j:=range s.Hash{s.Hash[j]^=a[j]^z[j]}
  if err=summaryWrite(b,k,s);err!=nil{return err}
 }
 return nil
}
func rangeKey(p string)[]byte{h:=prefixOf(p);k:=make([]byte,2+len(p));copy(k,h[:]);copy(k[2:],p);return k}
func updateRangeIndex(tx *bolt.Tx,p string,old,next Entry)error{
 if err:=updateSummary(tx.Bucket(summariesB),p,old,next);err!=nil{return err}
 k:=rangeKey(p)
 if next.Kind==""{return tx.Bucket(rangeIndexB).Delete(k)}
 if old.Kind==""{return tx.Bucket(rangeIndexB).Put(k,[]byte{1})};return nil
}
func initRanges(tx *bolt.Tx)error{
 for _,name:=range [][]byte{summariesB,remoteSummariesB,rangeIndexB}{if _,err:=tx.CreateBucketIfNotExists(name);err!=nil{return err}}
 m:=tx.Bucket(metaB);if string(m.Get([]byte("rangeVersion")))=="1"{return nil}
 a,err:=readEntries(tx.Bucket(entriesB));if err!=nil{return err}
 for p,e:=range a{if err=updateRangeIndex(tx,p,Entry{},e);err!=nil{return err}}
 r,err:=readEntries(tx.Bucket(remoteB));if err!=nil{return err}
 for p,e:=range r{if err=updateSummary(tx.Bucket(remoteSummariesB),p,Entry{},e);err!=nil{return err}}
 return m.Put([]byte("rangeVersion"),[]byte("1"))
}
func children(b *bolt.Bucket,pre []byte)(map[string]Summary,error){
 out:=map[string]Summary{};if len(pre)>1{return out,fs.ErrInvalid}
 // There are exactly 256 children at each of the two levels.
 k:=make([]byte,len(pre)+1);copy(k,pre)
 for i:=0;i<256;i++{k[len(pre)]=byte(i);s,err:=summaryRead(b,k);if err!=nil{return nil,err};if s.Count>0{out[hex.EncodeToString(k)]=s}}
 return out,nil
}
func(s *Store)rangeReply(pre []byte,epoch string,seq uint64)(RangeReply,error){
 var r RangeReply
 err:=s.db.View(func(tx *bolt.Tx)error{
  m:=tx.Bucket(metaB);r.Epoch=string(m.Get([]byte("epoch")));r.Seq=number(m.Get([]byte("seq")));r.Prefix=hex.EncodeToString(pre)
  if len(pre)>0&&(r.Epoch!=epoch||r.Seq!=seq){return errChanged}
  if len(pre)<2{var err error;r.Children,err=children(tx.Bucket(summariesB),pre);return err}
  r.Entries=map[string]Entry{};c:=tx.Bucket(rangeIndexB).Cursor()
  for k,_:=c.Seek(pre);k!=nil&&bytes.HasPrefix(k,pre);k,_=c.Next(){
   p:=string(k[2:]);var e Entry;if err:=get(tx.Bucket(entriesB),[]byte(p),&e);err!=nil{return err};r.Entries[p]=e
  };return nil
 });return r,err
}
func(s *Server)ranges(w http.ResponseWriter,r *http.Request){
 q:=r.URL.Query();pre,err:=hex.DecodeString(q.Get("prefix"));if err!=nil||len(pre)>2{fail(w,fs.ErrInvalid);return}
 var seq uint64
 if len(pre)>0{seq,err=strconv.ParseUint(q.Get("seq"),10,64);if err!=nil{fail(w,fs.ErrInvalid);return}}
 res,err:=s.store.rangeReply(pre,q.Get("epoch"),seq);if err!=nil{fail(w,err);return};reply(w,res)
}
func differences(a,b map[string]Summary)[]string{
 out:=[]string{};for k,v:=range a{if b[k]!=v{out=append(out,k)}};for k,v:=range b{if _,ok:=a[k];!ok&&v.Count>0{out=append(out,k)}};return out
}
func(c *Client)localChildren(pre []byte)(map[string]Summary,error){
 var a map[string]Summary;err:=c.store.db.View(func(tx *bolt.Tx)error{var err error;a,err=children(tx.Bucket(remoteSummariesB),pre);return err});return a,err
}
func(c *Client)remoteRange(ctx context.Context,pre,epoch string,seq uint64)(RangeReply,error){
 q:=url.Values{"prefix":{pre},"epoch":{epoch},"seq":{strconv.FormatUint(seq,10)}}
 var v RangeReply;err:=c.json(ctx,"/v1/range",q,&v);if err!=nil{return v,err}
 if v.Prefix!=pre||pre!=""&&(v.Epoch!=epoch||v.Seq!=seq){return v,errChanged}
 return v,nil
}
var errDense=errors.New("dense index difference")
func(c *Client)rangeReconcile(ctx context.Context,old ClientState)(ClientState,error){
 next:=old
 top,err:=c.remoteRange(ctx,"","",0);if err!=nil{return old,err}
 if top.Epoch!=old.Epoch||top.Seq<old.Seq{return old,errHistory}
 own,err:=c.localChildren(nil);if err!=nil{return old,err};diff:=differences(own,top.Children)
 if len(diff)>128{return old,errDense}
 leaves:=map[string]bool{}
 for _,pre:=range diff{
  p,err:=hex.DecodeString(pre);if err!=nil||len(p)!=1{return old,fs.ErrInvalid}
  own,err=c.localChildren(p);if err!=nil{return old,err}
  remote,err:=c.remoteRange(ctx,pre,top.Epoch,top.Seq);if err!=nil{return old,err}
  for _,leaf:=range differences(own,remote.Children){leaves[leaf]=true}
  if len(leaves)>512{return old,errDense}
 }
 next.Remote=cloneEntries(old.Remote)
 for p:=range old.Remote{h:=prefixOf(p);if leaves[hex.EncodeToString(h[:])]{delete(next.Remote,p)}}
 for leaf:=range leaves{
  remote,err:=c.remoteRange(ctx,leaf,top.Epoch,top.Seq);if err!=nil{return old,err}
  for p,e:=range remote.Entries{h:=prefixOf(p);if hex.EncodeToString(h[:])!=leaf||!validPath(p){return old,fs.ErrInvalid};next.Remote[p]=e}
 }
 next.Seq=top.Seq
 // Verify the reconstructed map against the snapshot's top-level summaries.
 check:=map[string]Summary{}
 for p,e:=range next.Remote{pre:=prefixOf(p);k:=hex.EncodeToString(pre[:1]);s:=check[k];s.Count++;h:=entryHash(p,e);for i:=range h{s.Hash[i]^=h[i]};check[k]=s}
 if len(differences(check,top.Children))!=0{return old,errChanged}
 return next,nil
}

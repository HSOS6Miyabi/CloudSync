package main

import (
 "errors"
 "fmt"
 "io/fs"
 "log"
 "os"
 "path/filepath"
 "sort"
 "strings"
 "sync"

 "github.com/fsnotify/fsnotify"
)

type Observer struct{
 root *os.Root
 watcher *fsnotify.Watcher
 mu sync.Mutex
 dirty map[string]bool
 full bool
 broken bool
 signal chan struct{}
 done chan struct{}
}
func startObserver(root *os.Root)*Observer{
 w,err:=fsnotify.NewWatcher();if err!=nil{log.Printf("filesystem notifications unavailable: %v",err);return nil}
 o:=&Observer{root:root,watcher:w,dirty:map[string]bool{},full:true,signal:make(chan struct{},1),done:make(chan struct{})}
 if err=o.register(".");err!=nil{o.broken=true;log.Printf("filesystem notifications: %v",err)}
 go o.loop();return o
}
func(o *Observer)close(){if o!=nil{o.watcher.Close();<-o.done}}
func(o *Observer)notify()<-chan struct{}{if o==nil{return nil};return o.signal}
func(o *Observer)wake(){select{case o.signal<-struct{}{}:default:}}
func(o *Observer)invalidate(){
 if o==nil{return};o.mu.Lock();o.full=true;o.dirty=map[string]bool{};o.mu.Unlock();o.wake()
}
func(o *Observer)register(p string)error{
 return fs.WalkDir(o.root.FS(),p,func(n string,d fs.DirEntry,err error)error{
  if err!=nil{return err};if n==workDir{return fs.SkipDir};if !d.IsDir(){return nil}
  return o.watcher.Add(filepath.Join(o.root.Name(),filepath.FromSlash(n)))
 })
}
func(o *Observer)loop(){
 defer close(o.done)
 for{select{
 case e,ok:=<-o.watcher.Events:
  if !ok{return}
  rel,err:=filepath.Rel(o.root.Name(),e.Name);if err!=nil{o.invalidate();continue}
  p:=filepath.ToSlash(rel)
  if p==workDir||strings.HasPrefix(p,workDir+"/"){continue}
  if p=="."||!validPath(p){o.invalidate();continue}
  tree:=e.Op&(fsnotify.Create|fsnotify.Remove|fsnotify.Rename)!=0
  if e.Op&(fsnotify.Remove|fsnotify.Rename)!=0{_ = o.watcher.Remove(e.Name)}
  if e.Op&fsnotify.Create!=0{if st,err:=o.root.Lstat(p);err==nil&&st.IsDir(){if err=o.register(p);err!=nil{o.mu.Lock();o.broken=true;o.mu.Unlock();o.invalidate()}}}
  o.mu.Lock();o.dirty[p]=o.dirty[p]||tree;if len(o.dirty)>8192{o.full=true;o.dirty=map[string]bool{}};o.mu.Unlock();o.wake()
 case _,ok:=<-o.watcher.Errors:
  if !ok{return};o.invalidate()
 }}
}
func(o *Observer)observe(root *os.Root,old map[string]Entry,force bool)(map[string]Entry,error){
 if o==nil{return scan(root,old,force)}
 o.mu.Lock();full:=force||o.full||o.broken;dirty:=o.dirty;o.dirty=map[string]bool{};o.full=false;o.mu.Unlock()
 var next map[string]Entry;var err error
 if full{
  if er:=o.register(".");er!=nil{o.mu.Lock();o.broken=true;o.mu.Unlock()}else{o.mu.Lock();o.broken=false;o.mu.Unlock()}
  next,err=scan(root,old,true)
 }else if len(dirty)==0{
  err=verifyRoot(root);next=old
 }else{next,err=scanChanged(root,old,dirty)}
 if err!=nil{o.invalidate()};return next,err
}
func scanChanged(root *os.Root,old map[string]Entry,dirty map[string]bool)(map[string]Entry,error){
 if err:=verifyRoot(root);err!=nil{return nil,err}
 out:=cloneEntries(old);paths:=make([]string,0,len(dirty));for p:=range dirty{paths=append(paths,p)}
 sort.Slice(paths,func(i,j int)bool{a,b:=strings.Count(paths[i],"/"),strings.Count(paths[j],"/");if a!=b{return a<b};return paths[i]<paths[j]})
 covered:=map[string]bool{}
 for _,p:=range paths{
  skipped:=false;for a:=range covered{if p==a||strings.HasPrefix(p,a+"/"){skipped=true;break}};if skipped{continue}
  st,err:=root.Lstat(p)
  if errors.Is(err,fs.ErrNotExist){
   delete(out,p);if old[p].Kind=="dir"{for q:=range out{if strings.HasPrefix(q,p+"/"){delete(out,q)}};covered[p]=true};continue
  }
  if err!=nil{return nil,err}
  if st.IsDir(){
   if !dirty[p]&&old[p].Kind=="dir"{continue}
   for q:=range out{if q==p||strings.HasPrefix(q,p+"/"){delete(out,q)}}
   err=fs.WalkDir(root.FS(),p,func(q string,d fs.DirEntry,err error)error{
    if err!=nil{return err};e,err:=inspect(root,q,old[q],true);if err!=nil{return err};if e.Kind==""{return errChanged};out[q]=e;return nil
   });if err!=nil{return nil,err};covered[p]=true
  }else{
   e,err:=inspect(root,p,old[p],true);if err!=nil{return nil,err};if e.Kind==""{return nil,errChanged};out[p]=e
   if old[p].Kind=="dir"{for q:=range out{if strings.HasPrefix(q,p+"/"){delete(out,q)}};covered[p]=true}
  }
 }
 names:=make(map[string]string,len(out))
 for p:=range out{q:=strings.ToLower(p);if prev,ok:=names[q];ok&&prev!=p{return nil,fmt.Errorf("case collision: %s and %s",prev,p)};names[q]=p}
 if err:=verifyRoot(root);err!=nil{return nil,err};return out,nil
}

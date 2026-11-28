package main

import (
 "context"
 "errors"
 "flag"
 "fmt"
 "log"
 "net/http"
 "os"
 "os/signal"
 "time"
)

func usage(){fmt.Fprintln(os.Stderr,"cloudsync server --root DIR --state DIR [--listen 127.0.0.1:8080]\ncloudsync client --root DIR --state DIR --server URL [--once] [--cloud-files] [--notify sse|websocket|poll]\nSet CLOUDSYNC_TOKEN to a secret of at least 16 characters.")}
func main(){if err:=run();err!=nil{log.Print(err);os.Exit(1)}}
func run()error{
 if len(os.Args)<2{usage();return errors.New("missing command")}
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt);defer stop()
 token:=os.Getenv("CLOUDSYNC_TOKEN")
 switch os.Args[1]{
 case "server":
  flags:=flag.NewFlagSet("server",flag.ContinueOnError);root:=flags.String("root","","ordinary workspace directory");state:=flags.String("state","","separate state directory");listen:=flags.String("listen","127.0.0.1:8080","HTTP listen address");interval:=flags.Duration("scan-interval",5*time.Second,"filesystem observation interval")
  if err:=flags.Parse(os.Args[2:]);err!=nil{return err};if *root==""||*state==""||*interval<=0{return errors.New("root, state and positive scan interval required")}
  s,err:=newServer(*root,*state,token);if err!=nil{return err};defer s.close()
  watchDone:=make(chan struct{});go func(){defer close(watchDone);s.watch(ctx,*interval)}()
  h:=&http.Server{Addr:*listen,Handler:s.handler(),ReadHeaderTimeout:10*time.Second,IdleTimeout:90*time.Second,MaxHeaderBytes:64<<10}
  done:=make(chan error,1);go func(){log.Printf("CloudSync listening on %s",*listen);done<-h.ListenAndServe()}()
  select{case err=<-done:stop();<-watchDone;return err;case <-ctx.Done():}
  shutdown,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
  err=h.Shutdown(shutdown);if err!=nil{_ = h.Close()};<-watchDone;return err
 case "client":
  flags:=flag.NewFlagSet("client",flag.ContinueOnError);root:=flags.String("root","","ordinary workspace directory");state:=flags.String("state","","separate state directory");server:=flags.String("server","","server base URL");interval:=flags.Duration("scan-interval",5*time.Second,"polling interval");once:=flags.Bool("once",false,"perform one synchronization pass");cloud:=flags.Bool("cloud-files",false,"Windows Cloud Files on-demand mode");notify:=flags.String("notify","sse","notification transport")
  if err:=flags.Parse(os.Args[2:]);err!=nil{return err};if *root==""||*state==""||*server==""||*interval<=0{return errors.New("root, state, server and positive scan interval required")}
  if *notify!="sse"&&*notify!="websocket"&&*notify!="poll"{return errors.New("invalid notification transport")}
  c,err:=newClient(*root,*state,*server,token,*cloud);if err!=nil{return err};defer c.close()
  if *once{return c.syncOnce(ctx,true)};c.run(ctx,*interval,*notify);return nil
 default:usage();return errors.New("unknown command")
 }
}

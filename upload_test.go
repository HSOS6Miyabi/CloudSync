package main
import (
 "bytes"
 "net/http"
 "net/http/httptest"
 "net/url"
 "os"
 "path/filepath"
 "strconv"
 "testing"
)
func TestUploadResume(t *testing.T){
 root,state:=t.TempDir(),t.TempDir()
 s,err:=newServer(root,state,"0123456789abcdef");if err!=nil{t.Fatal(err)}
 data:=bytes.Repeat([]byte("resumable chunk data!"),200000)
 m,err:=manifest(bytes.NewReader(data));if err!=nil||len(m.Chunks)<2{t.Fatalf("manifest: %v",err)}
 id:=digest([]byte("resume test"))
 q:=url.Values{"path":{"large.bin"},"basis":{"0"},"target":{m.Hash}}
 call:=func(method,route string,body []byte,offset int64)*httptest.ResponseRecorder{
  r:=httptest.NewRequest(method,route+"?"+q.Encode(),bytes.NewReader(body));r.Header.Set("Authorization","Bearer 0123456789abcdef");r.Header.Set("X-Operation-ID",id);r.Header.Set("X-Resume-Offset",strconv.FormatInt(offset,10))
  w:=httptest.NewRecorder();s.handler().ServeHTTP(w,r);return w
 }
 var first bytes.Buffer
 if err=encodeManifest(&first,m);err!=nil{t.Fatal(err)}
 first.WriteByte(1);first.Write(data[:m.Chunks[0].Length]);first.WriteByte(1)
 w:=call(http.MethodPut,"/v1/file",first.Bytes(),0);if w.Code<400{t.Fatalf("partial upload accepted: %d",w.Code)}
 offset:=int64(m.Chunks[0].Length)
 st,err:=os.Stat(filepath.Join(root,uploadStage(id)));if err!=nil||st.Size()!=offset{t.Fatalf("partial file: %v",err)}
 s.close();s,err=newServer(root,state,"0123456789abcdef");if err!=nil{t.Fatal(err)};defer s.close()
 w=call(http.MethodGet,"/v1/upload",nil,0);if w.Code!=200{t.Fatal(w.Code)}
 var rest bytes.Buffer;if err=writeDeltaFrom(&rest,bytes.NewReader(data),m,Manifest{},offset);err!=nil{t.Fatal(err)}
 w=call(http.MethodPut,"/v1/file",rest.Bytes(),offset);if w.Code!=200{t.Fatalf("resume %d: %s",w.Code,w.Body.String())}
 got,err:=os.ReadFile(filepath.Join(root,"large.bin"));if err!=nil||!bytes.Equal(got,data){t.Fatalf("bad content: %v",err)}
 w=call(http.MethodPut,"/v1/file",nil,offset);if w.Code!=200{t.Fatalf("duplicate commit: %d",w.Code)}
}

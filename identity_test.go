package main
import("os";"path/filepath";"testing")
func TestStableExternalMove(t *testing.T){
 s,_,_:=fixture(t);write(t,s.root.Name(),"old.txt",[]byte("original"));if err:=s.refresh(true);err!=nil{t.Fatal(err)}
 old,err:=s.store.entry("old.txt");if err!=nil||old.ObjectID==""||old.FileKey==""{t.Fatalf("identity %+v: %v",old,err)}
 if err=os.Rename(filepath.Join(s.root.Name(),"old.txt"),filepath.Join(s.root.Name(),"new.txt"));err!=nil{t.Fatal(err)}
 write(t,s.root.Name(),"new.txt",[]byte("edited after move"))
 if err=s.refresh(true);err!=nil{t.Fatal(err)}
 next,err:=s.store.entry("new.txt");if err!=nil||next.ObjectID!=old.ObjectID||next.Hash==old.Hash{t.Fatalf("identity not preserved: %+v %v",next,err)}
}

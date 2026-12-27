using System;using System.IO;using System.Text;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;using System.Security.Cryptography;using System.Threading.Tasks;
public sealed class N2FixtureImageLease : IDisposable {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr sa,uint disp,uint flags,IntPtr t);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,[Out]byte[] b,uint n);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder b,uint n,uint f);
 FileStream stream; public string Canonical{get;private set;} public string FileIdentity{get;private set;} public string Sha256{get;private set;}
 static string[] Identity(SafeFileHandle h) {
  byte[] id=new byte[24],attr=new byte[8];var name=new StringBuilder(32768);
  if(h.IsInvalid||!GetFileInformationByHandleEx(h,18,id,24)||!GetFileInformationByHandleEx(h,9,attr,8)||(BitConverter.ToUInt32(attr,0)&0x410)!=0||BitConverter.ToUInt32(attr,4)!=0)throw new IOException("ordinary image unavailable");
  uint n=GetFinalPathNameByHandleW(h,name,(uint)name.Capacity,0);if(n==0||n>=name.Capacity)throw new IOException("final image path unavailable");
  string canonical=name.ToString();if(!canonical.StartsWith(@"\\?\",StringComparison.Ordinal)||canonical.Length<7||canonical[5]!=':'||canonical[6]!='\\')throw new IOException("nonlocal image path");
  return new[]{canonical.Substring(4),Convert.ToHexString(id)};
 }
 public static N2FixtureImageLease Open(string path){
  SafeFileHandle h=CreateFileW(path,0x80000000,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
  N2FixtureImageLease pin=null;
  try{
   var id=Identity(h);pin=new N2FixtureImageLease{Canonical=id[0],FileIdentity=id[1],stream=new FileStream(h,FileAccess.Read)};
   pin.Sha256=Convert.ToHexString(SHA256.HashData(pin.stream));pin.CheckHeld();return pin;
  }catch{if(pin!=null)pin.Dispose();else h.Dispose();throw;}
 }
 public void CheckHeld(){if(stream==null)throw new IOException("pin closed");var now=Identity(stream.SafeFileHandle);if(!String.Equals(now[0],Canonical,StringComparison.OrdinalIgnoreCase)||now[1]!=FileIdentity)throw new IOException("held image identity changed");}
 public bool Matches(string actual){
  CheckHeld();
  using(var h=CreateFileW(actual,0x80,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero)){
   var candidate=Identity(h);return String.Equals(candidate[0],Canonical,StringComparison.OrdinalIgnoreCase)&&candidate[1]==FileIdentity;
  }
 }
 public void Dispose(){if(stream!=null){stream.Dispose();stream=null;}}
}

// Drain both child streams concurrently even after the bounded evidence
// prefix is full. No unbounded in-memory accumulation or pipe deadlock.
public static class N2BoundedCapture {
 public sealed class Receipt { public long Total{get;set;} public long Written{get;set;} public bool Truncated{get;set;} }
 public static async Task<Receipt> Drain(Stream input,Stream output,int maximum){
  if(maximum<=0||maximum>1024*1024)throw new ArgumentOutOfRangeException(nameof(maximum));
  byte[] buffer=new byte[16*1024];long total=0,written=0;
  for(;;){
   int n=await input.ReadAsync(buffer.AsMemory()).ConfigureAwait(false);if(n==0)break;
   total=checked(total+n);
   int copy=(int)Math.Min(n,maximum-written);
   if(copy>0){await output.WriteAsync(buffer.AsMemory(0,copy)).ConfigureAwait(false);written+=copy;}
  }
  return new Receipt{Total=total,Written=written,Truncated=total>written};
 }
}
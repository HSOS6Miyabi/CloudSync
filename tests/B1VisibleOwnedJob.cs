using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;

// Only an internally created job, no limits, no kill-on-close, no token changes.
// JOB_LIST enrolls the created process before execution; no other process assigned.
public sealed class B1VisibleOwnedJob : IDisposable
{
    [StructLayout(LayoutKind.Sequential)] struct Associate { public IntPtr Key, Port; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct StartupInfo {
        public int cb; public IntPtr reserved, desktop, title; public int x,y,xsize,ysize,xcount,ycount,fill,flags;
        public short show, reserved2len; public IntPtr reserved2, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)] struct StartupEx { public StartupInfo info; public IntPtr list; }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo { public IntPtr process, thread; public uint pid, tid; }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateJobObjectW(IntPtr a,string name);
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateIoCompletionPort(IntPtr file,IntPtr port,UIntPtr key,uint threads);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int cls,ref Associate a,int n);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attr,IntPtr value,IntPtr size,IntPtr prev,IntPtr returned);
    [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcessW(string exe,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref StartupEx si,out ProcessInfo pi);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetQueuedCompletionStatus(IntPtr port,out uint bytes,out UIntPtr key,out IntPtr overlapped,uint wait);
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageNameW(IntPtr process,uint flags,StringBuilder name,ref int chars);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr p,out uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int cls,IntPtr info,uint size,out uint returned);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool belongs);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowDelegate cb,IntPtr arg);
    delegate bool EnumWindowDelegate(IntPtr hwnd,IntPtr arg);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr hwnd,StringBuilder name,int capacity);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr hwnd,StringBuilder text,int capacity);
    [DllImport("user32.dll",SetLastError=true)] static extern IntPtr OpenInputDesktop(uint flags,bool inherit,uint access);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool GetUserObjectInformation(IntPtr handle,int index,StringBuilder value,int size,out int needed);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int cls,out int value,int size,out int returned);
    public static bool DefaultInputDesktop(){var h=OpenInputDesktop(0,false,1);if(h==IntPtr.Zero)return false;try{var s=new StringBuilder(256);int n;return GetUserObjectInformation(h,2,s,512,out n)&&s.ToString()=="Default";}finally{CloseDesktop(h);}}
    public static bool Elevated(IntPtr p){IntPtr t;if(!OpenProcessToken(p,8,out t))return false;try{int v,n;return GetTokenInformation(t,20,out v,4,out n)&&n==4&&v==1;}finally{CloseHandle(t);}}
    public uint[] Pids(){const int cap=1024;int bytes=8+IntPtr.Size*cap;var m=Marshal.AllocHGlobal(bytes);try{uint n;if(!QueryInformationJobObject(job,3,m,(uint)bytes,out n))throw new Win32Exception(Marshal.GetLastWin32Error());int assigned=Marshal.ReadInt32(m),count=Marshal.ReadInt32(m,4);if(assigned!=count||count<0||count>cap)throw new InvalidOperationException("Incomplete own job census");var p=new uint[count];for(int i=0;i<count;i++)p[i]=checked((uint)Marshal.ReadIntPtr(m,8+i*IntPtr.Size).ToInt64());return p;}finally{Marshal.FreeHGlobal(m);}}
    public bool Contains(IntPtr process){bool b;return IsProcessInJob(process,job,out b)&&b;}
    public sealed class Window {public long Hwnd{get;set;} public uint Pid{get;set;} public string Class{get;set;} public string Title{get;set;}}
    public Window[] Windows(){var own=new HashSet<uint>(Pids());var result=new List<Window>();EnumWindows((h,a)=>{uint p;GetWindowThreadProcessId(h,out p);if(!own.Contains(p)||!IsWindowVisible(h))return true;var c=new StringBuilder(256);var t=new StringBuilder(512);GetClassName(h,c,c.Capacity);GetWindowText(h,t,t.Capacity);result.Add(new Window{Hwnd=h.ToInt64(),Pid=p,Class=c.ToString(),Title=t.ToString()});return true;},IntPtr.Zero);return result.ToArray();}
    public static bool VisibleWindow(IntPtr hwnd,uint pid){uint observed;return GetWindowThreadProcessId(hwnd,out observed)!=0&&observed==pid&&IsWindowVisible(hwnd)&&DefaultInputDesktop();}
    [DllImport("user32.dll")] static extern bool IsChild(IntPtr parent,IntPtr child);
    [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("oleacc.dll")] static extern int AccessibleObjectFromWindow(IntPtr hwnd,uint objectId,ref Guid iid,[MarshalAs(UnmanagedType.Interface)] out object accessible);
    public string ExactButtonClass(IntPtr parent,IntPtr child,uint pid,IntPtr process){
        uint observed;if(child==IntPtr.Zero||child==parent||!ValidateWindow(parent,pid,process)||!IsChild(parent,child)||GetWindowThreadProcessId(child,out observed)==0||observed!=pid||!IsWindowVisible(child)||!IsWindowEnabled(child))return "";
        var name=new StringBuilder(256);GetClassName(child,name,name.Capacity);string c=name.ToString();return c=="TNewButton"||c=="Button"?c:"";
    }
    // Standard MSAA client object only. No window messages, coordinate input,
    // keyboard injection, or arbitrary object traversal.
    public static object AccessibleClient(IntPtr hwnd){var iid=new Guid("618736e0-3c3d-11cf-810c-00aa00389b71");object acc;return AccessibleObjectFromWindow(hwnd,0xfffffffcu,ref iid,out acc)==0?acc:null;}
    public bool ValidateWindow(IntPtr hwnd,uint pid,IntPtr process){uint observed;return GetWindowThreadProcessId(hwnd,out observed)!=0&&observed==pid&&IsWindowVisible(hwnd)&&Contains(process)&&DefaultInputDesktop();}
    IntPtr job,port,root;
    public uint RootPid { get; private set; }
    public B1VisibleOwnedJob() {
        job=CreateJobObjectW(IntPtr.Zero,null);
        if(job==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        port=CreateIoCompletionPort(new IntPtr(-1),IntPtr.Zero,UIntPtr.Zero,1);
        if(port==IntPtr.Zero){int e=Marshal.GetLastWin32Error();Dispose();throw new Win32Exception(e);}
        var a=new Associate{Key=new IntPtr(1),Port=port};
        if(!SetInformationJobObject(job,7,ref a,Marshal.SizeOf<Associate>())){int e=Marshal.GetLastWin32Error();Dispose();throw new Win32Exception(e);}
    }
    public uint Start(string exe,string commandLine,string cwd,bool consoleHidden) {
        if(root!=IntPtr.Zero) throw new InvalidOperationException("single launch only");
        IntPtr n=IntPtr.Zero;InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref n);
        if(n==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr list=Marshal.AllocHGlobal(n), handleList=Marshal.AllocHGlobal(IntPtr.Size);
        bool initialized=false;
        try {
            if(!InitializeProcThreadAttributeList(list,1,0,ref n)) throw new Win32Exception(Marshal.GetLastWin32Error()); initialized=true;
            Marshal.WriteIntPtr(handleList,job);
            // PROC_THREAD_ATTRIBUTE_JOB_LIST = ProcThreadAttributeValue(13,FALSE,TRUE,FALSE).
            if(!UpdateProcThreadAttribute(list,0,new IntPtr(0x0002000D),handleList,new IntPtr(IntPtr.Size),IntPtr.Zero,IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var si=new StartupEx{info=new StartupInfo{cb=Marshal.SizeOf<StartupEx>()},list=list}; ProcessInfo pi;
            uint flags=0x00080000u|(consoleHidden?0x08000000u:0u);
            if(!CreateProcessW(exe,new StringBuilder(commandLine),IntPtr.Zero,IntPtr.Zero,false,flags,IntPtr.Zero,cwd,ref si,out pi)) throw new Win32Exception(Marshal.GetLastWin32Error());
            root=pi.process;RootPid=pi.pid;CloseHandle(pi.thread);return RootPid;
        } finally {if(initialized)DeleteProcThreadAttributeList(list);Marshal.FreeHGlobal(handleList);Marshal.FreeHGlobal(list);}
    }
    public sealed class Event { public uint Message {get;set;} public uint Pid {get;set;} public string Image {get;set;} public bool ImageKnown {get;set;} }
    public Event Next(uint timeout) {
        uint msg;UIntPtr key;IntPtr data;
        if(!GetQueuedCompletionStatus(port,out msg,out key,out data,timeout)){int e=Marshal.GetLastWin32Error();if(e==258)return null;throw new Win32Exception(e);}
        if(key.ToUInt64()!=1)throw new InvalidOperationException("foreign completion key");
        uint pid=unchecked((uint)data.ToInt64()); var result=new Event{Message=msg,Pid=pid};
        if(msg==6&&pid!=0){IntPtr h=OpenProcess(0x1000,false,pid);if(h!=IntPtr.Zero){try{var path=new StringBuilder(32768);int n=path.Capacity;if(QueryFullProcessImageNameW(h,0,path,ref n)){result.Image=path.ToString();result.ImageKnown=true;}}finally{CloseHandle(h);}}}
        return result;
    }
    public bool RootExited(){return root!=IntPtr.Zero&&WaitForSingleObject(root,0)==0;}
    public uint RootExit(){if(!RootExited())throw new InvalidOperationException("root still active");uint code;if(!GetExitCodeProcess(root,out code))throw new Win32Exception(Marshal.GetLastWin32Error());return code;}
    public void Dispose(){if(root!=IntPtr.Zero){CloseHandle(root);root=IntPtr.Zero;}if(job!=IntPtr.Zero){CloseHandle(job);job=IntPtr.Zero;}if(port!=IntPtr.Zero){CloseHandle(port);port=IntPtr.Zero;}}
}
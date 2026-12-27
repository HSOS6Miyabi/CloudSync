# Opt-in helper for Windows Explorer Cloud Files status observation and A3 four-view matrix verification.
# Supports both isolated GitHub-hosted runners and explicitly authorized controlled Windows 11 desktops.
# Strictly performs zero F5 / manual refresh operations.
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -and $env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST -ne '1') {
    throw 'Hosted-only Explorer status observation (set CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST=1 for controlled desktop verification)'
}

$script:ExplorerStatusHeaders = @('Status','Availability status','状态','可用性状态')

if (-not ('CloudSyncA3Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class CloudSyncA3Native {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct PROPERTYKEY {
        public Guid fmtid;
        public uint pid;
        public PROPERTYKEY(string guid, uint id) { fmtid = new Guid(guid); pid = id; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct CM_COLUMNINFO {
        public uint cbSize;
        public uint dwMask;
        public uint dwState;
        public uint uWidth;
        public uint uDefaultWidth;
        public uint uIdealWidth;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)]
        public string wszName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ID_128 {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] Identifier;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ID_INFO {
        public ulong VolumeSerialNumber;
        public FILE_ID_128 FileId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ATTRIBUTE_TAG_INFO {
        public uint FileAttributes;
        public uint ReparseTag;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SHChangeNotifyEntry {
        public IntPtr pidl;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fRecursive;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int pt_x;
        public int pt_y;
    }

    [ComImport, Guid("6d5140c1-7436-11ce-8034-00aa006009fa"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IServiceProvider {
        [PreserveSig] int QueryService(ref Guid guidService, ref Guid riid, out IntPtr ppvObject);
    }

    [ComImport, Guid("d8ec27bb-3f3b-4042-b10a-4acfd924d453"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IColumnManager {
        [PreserveSig] int SetColumnInfo(ref PROPERTYKEY propkey, ref CM_COLUMNINFO pcmci);
        [PreserveSig] int GetColumnInfo(ref PROPERTYKEY propkey, ref CM_COLUMNINFO pcmci);
        [PreserveSig] int GetColumnCount(uint dwFlags, out uint puCount);
        [PreserveSig] int GetColumns(uint dwFlags, [Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 2)] PROPERTYKEY[] rgkeyOrder, uint cColumns);
        [PreserveSig] int SetColumns([In, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] PROPERTYKEY[] rgkeyOrder, uint cColumns);
    }

    [ComImport, Guid("7e9fb0d3-919f-4307-ab2e-9b1860310c93"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem2 {
        [PreserveSig] int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetParent(out IntPtr ppsi);
        [PreserveSig] int GetDisplayName(uint sigdnName, out IntPtr ppszName);
        [PreserveSig] int GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        [PreserveSig] int Compare(IntPtr psi, uint hint, out int piOrder);
        [PreserveSig] int GetPropertyStore(int flags, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetPropertyStoreWithCreateObject(int flags, [MarshalAs(UnmanagedType.IUnknown)] object punkCreateObject, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetPropertyStoreForKeys(IntPtr rgKeys, uint cKeys, int flags, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetPropertyDescriptionList(ref PROPERTYKEY keyType, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int Update(IntPtr pbc);
        [PreserveSig] int GetProperty(ref PROPERTYKEY key, IntPtr ppropvar);
    }

    [ComImport, Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore {
        [PreserveSig] int GetCount(out uint cProps);
        [PreserveSig] int GetAt(uint iProp, out PROPERTYKEY pkey);
        [PreserveSig] int GetValue(ref PROPERTYKEY key, IntPtr pv);
        [PreserveSig] int SetValue(ref PROPERTYKEY key, IntPtr pv);
        [PreserveSig] int Commit();
    }

    [ComImport, Guid("e318ad57-0aa0-450f-aca5-6fab7103d917"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPersistSerializedPropStorage {
        [PreserveSig] int SetFlags(int flags);
        [PreserveSig] int SetPropertyStorage(IntPtr psps, uint cb);
        [PreserveSig] int GetPropertyStorage(out IntPtr ppsps, out uint pcb);
    }

    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT lpRect);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr CreateWindowExW(uint exStyle, string cls, string name, uint style, int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);
    [DllImport("user32.dll")] private static extern bool DestroyWindow(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern int GetMessageW(out MSG msg, IntPtr hwnd, uint min, uint max);
    [DllImport("user32.dll")] private static extern bool PostThreadMessageW(uint threadId, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] private static extern IntPtr DefWindowProcW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetFileInformationByHandleEx(IntPtr h, int cls, out FILE_ID_INFO info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetFileInformationByHandleEx(IntPtr h, int cls, out FILE_ATTRIBUTE_TAG_INFO info, uint size);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern int SHCreateItemFromParsingName(string path, IntPtr pbc, ref Guid riid, out IShellItem2 item);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern int SHParseDisplayName(string name, IntPtr pbc, out IntPtr ppidl, uint sfgaoIn, out uint psfgaoOut);
    [DllImport("shell32.dll")] private static extern uint SHChangeNotifyRegister(IntPtr hwnd, int sources, int events, uint msg, int entries, ref SHChangeNotifyEntry entry);
    [DllImport("shell32.dll")] private static extern bool SHChangeNotifyDeregister(uint id);
    [DllImport("shell32.dll")] private static extern IntPtr SHChangeNotification_Lock(IntPtr hChange, uint dwProcId, out IntPtr pppidl, out int plEvent);
    [DllImport("shell32.dll")] private static extern bool SHChangeNotification_Unlock(IntPtr hLock);
    [DllImport("ole32.dll")] private static extern void CoTaskMemFree(IntPtr pv);
    [DllImport("ole32.dll")] private static extern int PropVariantClear(IntPtr pvar);
    [DllImport("propsys.dll")] private static extern int PSCreateMemoryPropertyStore(ref Guid riid, out IntPtr ppv);
    [DllImport("cldapi.dll", CharSet = CharSet.Unicode)] private static extern int CfGetSyncRootInfoByPath(string filePath, int infoClass, IntPtr infoBuffer, uint infoBufferLength, out uint returnedLength);

    public static bool EnableStatusColumns([MarshalAs(UnmanagedType.IDispatch)] object explorerWindow) {
        var sp = explorerWindow as IServiceProvider;
        if (sp == null) return false;
        Guid sidTop = new Guid("4C96BE40-915C-11CF-99D3-00AA004AE837");
        Guid iidSp = new Guid("6d5140c1-7436-11ce-8034-00aa006009fa");
        IntPtr pTop;
        if (sp.QueryService(ref sidTop, ref iidSp, out pTop) < 0 || pTop == IntPtr.Zero) return false;
        try {
            var topSp = (IServiceProvider)Marshal.GetObjectForIUnknown(pTop);
            Guid sidFolderView = new Guid("cde725b0-ccc9-4519-917e-325d72fab4ce");
            Guid iidCm = new Guid("d8ec27bb-3f3b-4042-b10a-4acfd924d453");
            IntPtr pCm;
            if (topSp.QueryService(ref sidFolderView, ref iidCm, out pCm) < 0 || pCm == IntPtr.Zero) return false;
            try {
                var cm = (IColumnManager)Marshal.GetObjectForIUnknown(pCm);
                uint count = 0;
                if (cm.GetColumnCount(2, out count) < 0 || count == 0) return false;
                var cols = new PROPERTYKEY[count];
                if (cm.GetColumns(2, cols, count) < 0) return false;
                var list = new List<PROPERTYKEY>(cols);
                var uiStatus = new PROPERTYKEY("E77E90DF-6271-4F5B-834F-2DD1F245DDA4", 2);
                var progress = new PROPERTYKEY("E77E90DF-6271-4F5B-834F-2DD1F245DDA4", 4);
                bool changed = false;
                if (!ContainsKey(list, uiStatus)) {
                    int insertAt = list.Count > 1 ? 1 : list.Count;
                    list.Insert(insertAt, uiStatus);
                    changed = true;
                }
                if (!ContainsKey(list, progress)) {
                    int insertAt = list.Count > 2 ? 2 : list.Count;
                    list.Insert(insertAt, progress);
                    changed = true;
                }
                if (changed) {
                    if (cm.SetColumns(list.ToArray(), (uint)list.Count) < 0) return false;
                }
                SetWidth(cm, uiStatus, 180);
                SetWidth(cm, progress, 150);
                return true;
            } finally { Marshal.Release(pCm); }
        } finally { Marshal.Release(pTop); }
    }

    private static bool ContainsKey(List<PROPERTYKEY> list, PROPERTYKEY key) {
        foreach (var k in list) { if (k.fmtid == key.fmtid && k.pid == key.pid) return true; }
        return false;
    }

    private static void SetWidth(IColumnManager cm, PROPERTYKEY key, uint width) {
        var info = new CM_COLUMNINFO();
        info.cbSize = (uint)Marshal.SizeOf(typeof(CM_COLUMNINFO));
        info.dwMask = 0x00000003; // CM_MASK_WIDTH | CM_MASK_STATE
        info.dwState = 0x00000001; // CM_STATE_VISIBLE
        info.uWidth = width;
        cm.SetColumnInfo(ref key, ref info);
    }

    public static string GetFileIdentityJson(string path) {
        IntPtr h = CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (h == new IntPtr(-1) || h == IntPtr.Zero) {
            return "{\"error\":" + Marshal.GetLastWin32Error() + "}";
        }
        try {
            FILE_ID_INFO idInfo;
            FILE_ATTRIBUTE_TAG_INFO tagInfo;
            if (!GetFileInformationByHandleEx(h, 18, out idInfo, (uint)Marshal.SizeOf(typeof(FILE_ID_INFO))))
                return "{\"error\":" + Marshal.GetLastWin32Error() + "}";
            if (!GetFileInformationByHandleEx(h, 9, out tagInfo, (uint)Marshal.SizeOf(typeof(FILE_ATTRIBUTE_TAG_INFO))))
                return "{\"error\":" + Marshal.GetLastWin32Error() + "}";
            ulong low = BitConverter.ToUInt64(idInfo.FileId.Identifier, 0);
            ulong high = BitConverter.ToUInt64(idInfo.FileId.Identifier, 8);
            string fileHex = high == 0 ? low.ToString("x16") : (high.ToString("x16") + low.ToString("x16"));
            string volHex = idInfo.VolumeSerialNumber.ToString("x16");
            bool isReparse = (tagInfo.FileAttributes & 0x400) != 0;
            return string.Format("{{\"volumeSerial\":\"{0}\",\"fileId\":\"{1}\",\"key\":\"{0}:{1}\",\"attributes\":{2},\"isReparsePoint\":{3},\"reparseTag\":{4}}}",
                volHex, fileHex, tagInfo.FileAttributes, isReparse ? "true" : "false", tagInfo.ReparseTag);
        } finally { CloseHandle(h); }
    }

    public static uint QueryCfSyncRootHr(string path) {
        IntPtr buf = Marshal.AllocHGlobal(2048);
        try {
            uint ret = 0;
            int hr = CfGetSyncRootInfoByPath(path, 0, buf, 2048, out ret);
            return unchecked((uint)hr);
        } finally { Marshal.FreeHGlobal(buf); }
    }

    public static Dictionary<string, object> ReadShellProperties(string path) {
        var dict = new Dictionary<string, object>();
        Guid iid = new Guid("7e9fb0d3-919f-4307-ab2e-9b1860310c93");
        IShellItem2 item;
        int hr = SHCreateItemFromParsingName(path, IntPtr.Zero, ref iid, out item);
        dict["itemHr"] = string.Format("0x{0:X8}", unchecked((uint)hr));
        if (hr < 0 || item == null) return dict;

        var kPlaceholder = new PROPERTYKEY("B2F9B9D6-FEC4-4DD5-94D7-8957488C807B", 2);
        var kUiStatus = new PROPERTYKEY("E77E90DF-6271-4F5B-834F-2DD1F245DDA4", 2);
        var kProviderState = new PROPERTYKEY("E77E90DF-6271-4F5B-834F-2DD1F245DDA4", 3);
        var kProgress = new PROPERTYKEY("E77E90DF-6271-4F5B-834F-2DD1F245DDA4", 4);
        var kSyncFlags = new PROPERTYKEY("FCEFF153-E839-4CF3-A9E7-EA22832094B8", 103);
        var kDescShare = new PROPERTYKEY("FCEFF153-E839-4CF3-A9E7-EA22832094B8", 118);
        var kCustomStates = new PROPERTYKEY("FCEFF153-E839-4CF3-A9E7-EA22832094B8", 120);

        dict["System.FilePlaceholderStatus({B2F9B9D6-FEC4-4DD5-94D7-8957488C807B}:2)"] = ReadUIntProp(item, kPlaceholder);
        dict["System.StorageProviderUIStatus({E77E90DF-6271-4F5B-834F-2DD1F245DDA4}:2)"] = ReadAnyProp(item, kUiStatus);
        dict["System.StorageProviderState({E77E90DF-6271-4F5B-834F-2DD1F245DDA4}:3)"] = ReadUIntProp(item, kProviderState);
        dict["System.StorageProviderTransferProgress({E77E90DF-6271-4F5B-834F-2DD1F245DDA4}:4)"] = ReadUInt64VecProp(item, kProgress);
        dict["PKEY_SyncTransferStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:103)"] = ReadUIntProp(item, kSyncFlags);
        dict["System.StorageProviderDescendantSharingStatus({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:118)"] = ReadUIntProp(item, kDescShare);
        dict["System.StorageProviderCustomStates({FCEFF153-E839-4CF3-A9E7-EA22832094B8}:120)"] = ReadCustomStatesProp(item, kCustomStates);
        return dict;
    }

    private static object ReadUIntProp(IShellItem2 item, PROPERTYKEY key) {
        IntPtr pv = Marshal.AllocHGlobal(32);
        for (int i = 0; i < 32; i++) Marshal.WriteByte(pv, i, 0);
        try {
            if (item.GetProperty(ref key, pv) < 0) return null;
            ushort vt = (ushort)Marshal.ReadInt16(pv, 0);
            if (vt == 19 || vt == 3 || vt == 18 || vt == 2) return unchecked((uint)Marshal.ReadInt32(pv, 8));
            return null;
        } finally { PropVariantClear(pv); Marshal.FreeHGlobal(pv); }
    }

    private static object ReadAnyProp(IShellItem2 item, PROPERTYKEY key) {
        IntPtr pv = Marshal.AllocHGlobal(32);
        for (int i = 0; i < 32; i++) Marshal.WriteByte(pv, i, 0);
        try {
            if (item.GetProperty(ref key, pv) < 0) return null;
            ushort vt = (ushort)Marshal.ReadInt16(pv, 0);
            if (vt == 0 || vt == 1) return null;
            if (vt == 31) {
                IntPtr s = Marshal.ReadIntPtr(pv, 8);
                return s != IntPtr.Zero ? Marshal.PtrToStringUni(s) : null;
            }
            if (vt == 19 || vt == 3) return unchecked((uint)Marshal.ReadInt32(pv, 8));
            return "vt=0x" + vt.ToString("X4");
        } finally { PropVariantClear(pv); Marshal.FreeHGlobal(pv); }
    }

    private static ulong[] ReadUInt64VecProp(IShellItem2 item, PROPERTYKEY key) {
        IntPtr pv = Marshal.AllocHGlobal(32);
        for (int i = 0; i < 32; i++) Marshal.WriteByte(pv, i, 0);
        try {
            if (item.GetProperty(ref key, pv) < 0) return null;
            ushort vt = (ushort)Marshal.ReadInt16(pv, 0);
            if (vt != 0x1015) return null;
            int count = Marshal.ReadInt32(pv, 8);
            IntPtr ptr = Marshal.ReadIntPtr(pv, 16);
            if (count <= 0 || count > 16 || ptr == IntPtr.Zero) return null;
            var arr = new ulong[count];
            for (int i = 0; i < count; i++) arr[i] = unchecked((ulong)Marshal.ReadInt64(ptr, i * 8));
            return arr;
        } finally { PropVariantClear(pv); Marshal.FreeHGlobal(pv); }
    }

    private static object ReadCustomStatesProp(IShellItem2 item, PROPERTYKEY key) {
        IntPtr pv = Marshal.AllocHGlobal(32);
        for (int i = 0; i < 32; i++) Marshal.WriteByte(pv, i, 0);
        try {
            if (item.GetProperty(ref key, pv) < 0) return new string[0];
            ushort vt = (ushort)Marshal.ReadInt16(pv, 0);
            if (vt != 0x1011 && vt != 0x0041) return new string[0];
            int len = Marshal.ReadInt32(pv, 8);
            IntPtr data = Marshal.ReadIntPtr(pv, 16);
            if (len <= 0 || len > 1048576 || data == IntPtr.Zero) return new string[0];
            Guid iidStore = new Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99");
            IntPtr pMem;
            if (PSCreateMemoryPropertyStore(ref iidStore, out pMem) < 0 || pMem == IntPtr.Zero) return new string[0];
            try {
                var memObj = Marshal.GetObjectForIUnknown(pMem);
                var persist = memObj as IPersistSerializedPropStorage;
                var store = memObj as IPropertyStore;
                if (persist == null || store == null || persist.SetPropertyStorage(data, (uint)len) < 0) return new string[0];
                var kIds = new PROPERTYKEY("FCEFF153-E839-4CF3-A9E7-EA22832094B8", 121);
                var kIcons = new PROPERTYKEY("FCEFF153-E839-4CF3-A9E7-EA22832094B8", 123);
                string[] ids = ReadStrVecFromStore(store, kIds);
                string[] icons = ReadStrVecFromStore(store, kIcons);
                var result = new List<string>();
                for (int i = 0; i < ids.Length; i++) {
                    string ic = i < icons.Length ? icons[i] : "";
                    result.Add(ids[i] + ":" + ic);
                }
                return result.ToArray();
            } finally { Marshal.Release(pMem); }
        } finally { PropVariantClear(pv); Marshal.FreeHGlobal(pv); }
    }

    private static string[] ReadStrVecFromStore(IPropertyStore store, PROPERTYKEY key) {
        IntPtr pv = Marshal.AllocHGlobal(32);
        for (int i = 0; i < 32; i++) Marshal.WriteByte(pv, i, 0);
        try {
            if (store.GetValue(ref key, pv) < 0) return new string[0];
            ushort vt = (ushort)Marshal.ReadInt16(pv, 0);
            if (vt != 0x101F) return new string[0];
            int count = Marshal.ReadInt32(pv, 8);
            IntPtr ptr = Marshal.ReadIntPtr(pv, 16);
            if (count <= 0 || count > 64 || ptr == IntPtr.Zero) return new string[0];
            var res = new string[count];
            for (int i = 0; i < count; i++) {
                IntPtr s = Marshal.ReadIntPtr(ptr, i * IntPtr.Size);
                res[i] = s != IntPtr.Zero ? Marshal.PtrToStringUni(s) : "";
            }
            return res;
        } finally { PropVariantClear(pv); Marshal.FreeHGlobal(pv); }
    }

    private static long s_updateDirCount;
    private static long s_updateItemCount;
    private static uint s_notifyThreadId;
    private static Thread s_notifyThread;

    public static void StartShellNotifyObserver(string folderPath) {
        StopShellNotifyObserver();
        Interlocked.Exchange(ref s_updateDirCount, 0);
        Interlocked.Exchange(ref s_updateItemCount, 0);
        var ready = new ManualResetEventSlim(false);
        s_notifyThread = new Thread(() => {
            s_notifyThreadId = GetCurrentThreadId();
            IntPtr pidl = IntPtr.Zero;
            uint attrs = 0;
            if (SHParseDisplayName(folderPath, IntPtr.Zero, out pidl, 0, out attrs) < 0 || pidl == IntPtr.Zero) {
                ready.Set();
                return;
            }
            IntPtr hwnd = CreateWindowExW(0, "STATIC", "CloudSyncA3Notify", 0, 0, 0, 0, 0, new IntPtr(-3), IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            uint regId = 0;
            if (hwnd != IntPtr.Zero) {
                var entry = new SHChangeNotifyEntry { pidl = pidl, fRecursive = true };
                // SHCNRF_InterruptLevel (1) | SHCNRF_ShellLevel (2) | SHCNRF_NewDelivery (0x8000)
                // Events: SHCNE_UPDATEDIR (0x1000) | SHCNE_UPDATEITEM (0x2000)
                regId = SHChangeNotifyRegister(hwnd, 0x8003, 0x3000, 0x8001, 1, ref entry);
            }
            ready.Set();
            MSG msg;
            while (GetMessageW(out msg, IntPtr.Zero, 0, 0) > 0) {
                if (msg.message == 0x0012) break;
                if (msg.message == 0x8001) {
                    IntPtr pppidl;
                    int lEvent = 0;
                    IntPtr hLock = SHChangeNotification_Lock(msg.wParam, (uint)msg.lParam.ToInt64(), out pppidl, out lEvent);
                    if (hLock != IntPtr.Zero) {
                        SHChangeNotification_Unlock(hLock);
                    } else {
                        lEvent = (int)msg.lParam.ToInt64();
                    }
                    if ((lEvent & 0x1000) != 0) Interlocked.Increment(ref s_updateDirCount);
                    if ((lEvent & 0x2000) != 0) Interlocked.Increment(ref s_updateItemCount);
                }
            }
            if (regId != 0) SHChangeNotifyDeregister(regId);
            if (hwnd != IntPtr.Zero) DestroyWindow(hwnd);
            if (pidl != IntPtr.Zero) CoTaskMemFree(pidl);
        });
        s_notifyThread.IsBackground = true;
        s_notifyThread.Start();
        ready.Wait(3000);
    }

    public static long[] ReadShellNotifyCounts(bool reset) {
        long dir = reset ? Interlocked.Exchange(ref s_updateDirCount, 0) : Interlocked.Read(ref s_updateDirCount);
        long item = reset ? Interlocked.Exchange(ref s_updateItemCount, 0) : Interlocked.Read(ref s_updateItemCount);
        return new long[] { item, dir };
    }

    public static void StopShellNotifyObserver() {
        uint tid = s_notifyThreadId;
        if (tid != 0 && s_notifyThread != null && s_notifyThread.IsAlive) {
            PostThreadMessageW(tid, 0x0012, IntPtr.Zero, IntPtr.Zero);
            s_notifyThread.Join(1500);
        }
        s_notifyThreadId = 0;
        s_notifyThread = null;
    }
}
'@
}

function Classify-StatusPixels($Bitmap) {
    $blue=0;$green=0;$amber=0;$red=0;$gray=0
    $left=$Bitmap.Width;$top=$Bitmap.Height;$right=-1;$bottom=-1
    for ($y=0;$y -lt $Bitmap.Height;$y++) {
        for ($x=0;$x -lt $Bitmap.Width;$x++) {
            $c=$Bitmap.GetPixel($x,$y)
            $hit=$false
            if ($c.B -gt $c.R+80 -and $c.B -gt $c.G+40) { $blue++; $hit=$true }
            elseif ($c.G -gt $c.R+45 -and $c.G -gt $c.B+35) { $green++; $hit=$true }
            elseif ($c.R -gt $c.B+80 -and $c.G -gt $c.B+45) { $amber++; $hit=$true }
            elseif ($c.R -gt $c.G+70 -and $c.R -gt $c.B+70) { $red++; $hit=$true }
            elseif ($c.R -lt 215 -and $c.G -lt 215 -and $c.B -lt 215 -and [Math]::Abs([int]$c.R-[int]$c.B) -le 35) { $gray++ }
            if ($hit) {
                $left=[Math]::Min($x,$left);$right=[Math]::Max($x,$right)
                $top=[Math]::Min($y,$top);$bottom=[Math]::Max($y,$bottom)
            }
        }
    }
    $glyph = 'empty-or-neutral'
    if ($right -ge $left -and $bottom -ge $top) {
        $w=$right-$left+1;$h=$bottom-$top+1
        $fill=($blue+$green+$amber+$red)/[Math]::Max(1.0, [double]($w*$h))
        if ($blue -gt 0 -and $green -eq 0 -and $w -ge 1.15*$h -and $fill -lt 0.60) { $glyph = 'blue-cloud' }
        elseif ($blue -gt 0 -and $green -eq 0) { $glyph = 'blue-sync-arrows' }
        elseif ($green -gt 0 -and $blue -eq 0 -and $fill -ge 0.58) { $glyph = 'green-filled-check' }
        elseif ($green -gt 0 -and $blue -eq 0) { $glyph = 'green-hollow-check' }
        elseif ($red -gt 10) { $glyph = 'red-error' }
        elseif ($amber -gt 10) { $glyph = 'amber-warning' }
    }
    return [ordered]@{
        glyph=$glyph; bluePixels=$blue; greenPixels=$green; amberPixels=$amber; redPixels=$red; neutralInkPixels=$gray
        width=$Bitmap.Width; height=$Bitmap.Height
    }
}

# Hosted Win11 can render a glyph without exposing a TableItem text value.
function Get-HostedStatusGlyph($Bitmap) {
    $blue=0;$green=0
    $left=$Bitmap.Width;$top=$Bitmap.Height;$right=-1;$bottom=-1
    for ($y=0;$y -lt $Bitmap.Height;$y++) {
        for ($x=0;$x -lt $Bitmap.Width;$x++) {
            $c=$Bitmap.GetPixel($x,$y)
            if ($c.B -gt $c.R+100 -and $c.B -gt $c.G+55) { $blue++ }
            elseif ($c.G -gt $c.R+50 -and $c.G -gt $c.B+40) { $green++ }
            else { continue }
            $left=[Math]::Min($x,$left);$right=[Math]::Max($x,$right)
            $top=[Math]::Min($y,$top);$bottom=[Math]::Max($y,$bottom)
        }
    }
    $w=$right-$left+1;$h=$bottom-$top+1
    if ($w -lt 8 -or $h -lt 6 -or $w -gt 48 -or $h -gt 48) { return }
    $fill=($blue+$green)/($w*$h)
    if (!$green -and $w -ge 1.18*$h -and $w -le 1.65*$h -and $fill -gt 0.17 -and $fill -lt 0.55) { return 'blue-cloud' }
    if (!$blue -and [Math]::Abs($w-$h) -le 2 -and $fill -gt 0.61 -and $fill -lt 0.88) { return 'green-filled' }
}

function Get-HostedStatusCell($Root,$Row,$Window,$File,[IntPtr]$ExpectedHwnd) {
    $selection=$Window.Document.SelectedItems()
    if ($selection.Count -ne 1 -or $selection.Item(0).Path -ine $File.Path -or
        $Row.Current.IsOffscreen -or [ExplorerInput]::GetForegroundWindow() -ne $ExpectedHwnd) { return }
    $r=$Row.Current.BoundingRectangle
    $headers=@($Root.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition) | Where-Object {
        try {
            $b=$_.Current.BoundingRectangle
            !$_.Current.IsOffscreen -and !$b.IsEmpty -and $b.Bottom -le $r.Top -and
                $b.Left -ge $r.Left -and $b.Right -le $r.Right -and
                $_.Current.Name -in $script:ExplorerStatusHeaders -and
                $_.Current.ControlType -in @([Windows.Automation.ControlType]::HeaderItem,[Windows.Automation.ControlType]::Button,[Windows.Automation.ControlType]::SplitButton)
        } catch { $false }
    })
    if ($headers.Count -ne 1) { Write-Host "HOLD: visible Status headers matching row = $($headers.Count)"; return }
    $b=$headers[0].Current.BoundingRectangle
    $area=[Drawing.Rectangle]::new([int]$b.Left+1,[int]$r.Top+2,[int]$b.Width-2,[int]$r.Height-4)
    if ($area.Width -lt 12 -or $area.Width -gt 512 -or $area.Height -lt 10 -or $area.Height -gt 128 -or
        ![Windows.Forms.Screen]::PrimaryScreen.Bounds.Contains($area)) { return }
    foreach ($x in $area.Left,($area.Right-1)) {
        if ([ExplorerInput]::RootAt($x,[int]($r.Top+$r.Height/2)) -ne $ExpectedHwnd) { return }
    }
    $image=[Drawing.Bitmap]::new($area.Width,$area.Height)
    try {
        $g=[Drawing.Graphics]::FromImage($image)
        try { $g.CopyFromScreen($area.Location,[Drawing.Point]::Empty,$area.Size) }
        finally { $g.Dispose() }
        $glyph=Get-HostedStatusGlyph $image
        if (!$glyph) { return }
        return [pscustomobject]@{text=$glyph;source='pixels';header=$headers[0].Current.Name;tick=[Diagnostics.Stopwatch]::GetTimestamp();bounds=$area}
    } finally { $image.Dispose() }
}

function Get-NativeStatusObservation($Window,[IntPtr]$ExpectedHwnd,[uint32]$ExpectedPid,[string]$Directory,[string]$FileName) {
    $actualRootHwnd = [ExplorerInput]::GetAncestor([IntPtr]([long]$Window.HWND), 2)
    if ($actualRootHwnd -eq [IntPtr]::Zero) { $actualRootHwnd = [IntPtr]([long]$Window.HWND) }
    if ($actualRootHwnd -ne $ExpectedHwnd -or
        $Window.Document.Folder.Self.Path -ine $Directory -or
        [int]$Window.Document.CurrentViewMode -ne 4) { throw 'HOLD: native status view identity changed' }
    [uint32]$actualPid=0
    if ([ExplorerInput]::GetWindowThreadProcessId($ExpectedHwnd,[ref]$actualPid) -eq 0 -or
        $actualPid -ne $ExpectedPid) { throw 'HOLD: native status window process changed' }
    $root=[Windows.Automation.AutomationElement]::FromHandle($ExpectedHwnd)
    if (!$root -or $root.Current.ProcessId -ne $ExpectedPid -or
        [long]$root.Current.NativeWindowHandle -ne [long]$ExpectedHwnd) { throw 'HOLD: native status UIA identity changed' }
    $file=$Window.Document.Folder.ParseName($FileName)
    if (!$file -or $file.Path -ine (Join-Path $Directory $FileName)) { throw 'HOLD: native status file identity changed' }
    $displayNames = @([string]$file.Name, $FileName, [IO.Path]::GetFileNameWithoutExtension($FileName)) | Select-Object -Unique
    $rows=@()
    foreach ($dn in $displayNames) {
        $condition=New-Object System.Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::NameProperty),$dn
        $rows=@($root.FindAll([Windows.Automation.TreeScope]::Descendants,$condition)|Where-Object {
            $_.Current.ControlType -eq [Windows.Automation.ControlType]::DataItem -or
            $_.Current.ControlType -eq [Windows.Automation.ControlType]::ListItem
        })
        if ($rows.Count -eq 1) { break }
    }
    if ($rows.Count -ne 1) {
        $selection = $Window.Document.SelectedItems()
        if ($selection.Count -eq 1 -and $selection.Item(0).Path -ieq $file.Path) {
            $selectedCondition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.SelectionItemPattern]::IsSelectedProperty,$true)
            $rows = @($root.FindAll([Windows.Automation.TreeScope]::Descendants,$selectedCondition) | Where-Object {
                !$_.Current.IsOffscreen -and $_.Current.ProcessId -eq $ExpectedPid -and
                $_.Current.ControlType -in @([Windows.Automation.ControlType]::ListItem,[Windows.Automation.ControlType]::DataItem)
            })
        }
    }
    if ($rows.Count -ne 1) { Write-Host "HOLD: matching Explorer rows = $($rows.Count)"; return $null }
    $candidates=@()
    foreach ($cell in $rows[0].FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)) {
        try {
            if ($cell.Current.IsOffscreen) { continue }
            $rect=$cell.Current.BoundingRectangle
            if ($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0) { continue }
            $headerName = $null
            $pattern=$null
            if ($cell.TryGetCurrentPattern([Windows.Automation.TableItemPattern]::Pattern,[ref]$pattern)) {
                $headers=@($pattern.Current.GetColumnHeaderItems())
                if ($headers.Count -eq 1 -and $headers[0].Current.Name -in $script:ExplorerStatusHeaders) {
                    $headerName = $headers[0].Current.Name
                }
            }
            if (-not $headerName -and $cell.Current.AutomationId -eq 'System.StorageProviderUIStatus') {
                $headerName = if (-not [string]::IsNullOrWhiteSpace($cell.Current.Name)) { $cell.Current.Name } else { 'System.StorageProviderUIStatus' }
            }
            if (-not $headerName) { continue }
            $text = ''
            $vp=$null
            if ($cell.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern,[ref]$vp)) {
                $text=[string]$vp.Current.Value
            }
            if ([string]::IsNullOrWhiteSpace($text)) {
                $nm=[string]$cell.Current.Name
                if ($nm -notin $script:ExplorerStatusHeaders -and $nm -notin $displayNames) { $text=$nm }
            }
            if ([string]::IsNullOrWhiteSpace($text)) { continue }
            $candidates+= [pscustomobject]@{text=$text;source='table';tick=[Diagnostics.Stopwatch]::GetTimestamp();header=$headerName;bounds=$rect}
        } catch [Windows.Automation.ElementNotAvailableException] {}
    }
    if (!$candidates.Count) { return Get-HostedStatusCell $root $rows[0] $Window $file $ExpectedHwnd }
    if ($candidates.Count -ne 1) { return $candidates[0] }
    return $candidates[0]
}

function Wait-NativeStatusObservation($Window,[IntPtr]$Hwnd,[uint32]$ExpectedPid,[string]$Directory,[string]$FileName,[scriptblock]$Accept) {
    $deadline=[Diagnostics.Stopwatch]::StartNew()
    $prior=$null
    do {
        $value=Get-NativeStatusObservation $Window $Hwnd $ExpectedPid $Directory $FileName
        if ($null -ne $value -and (& $Accept $value)) {
            if ($null -ne $prior -and $prior.source -ceq $value.source -and $prior.header -ceq $value.header -and $prior.text -ceq $value.text) {
                $spacing=($value.tick-$prior.tick)*1000.0/[Diagnostics.Stopwatch]::Frequency
                if ($spacing -ge 200) {
                    return [pscustomobject]@{text=$value.text;source=$value.source;header=$value.header;tick=$value.tick;firstConsistentTick=$prior.tick;observationSpacingMs=$spacing;bounds=$value.bounds}
                }
            }
            $prior=$value
        } else {
            $prior=$null
        }
        Start-Sleep -Milliseconds 220
    } while ($deadline.Elapsed.TotalSeconds -lt 15)
    throw 'HOLD: native Status column is inaccessible or did not visibly update; no refresh was requested'
}

function Get-NativeStatusElapsed([long]$Start,[long]$End) {
    return [Math]::Round(($End-$Start)*1000.0/[Diagnostics.Stopwatch]::Frequency,3)
}

function Save-ExplorerWindowAndCrop([IntPtr]$Hwnd,[System.Windows.Rect]$ScreenBounds,[string]$FullPngPath,[string]$CropPngPath) {
    $wr = New-Object CloudSyncA3Native+RECT
    if (-not [CloudSyncA3Native]::GetWindowRect($Hwnd, [ref]$wr)) {
        throw 'Cannot query Explorer window bounds'
    }
    $winW = [Math]::Max(320, $wr.Right - $wr.Left)
    $winH = [Math]::Max(240, $wr.Bottom - $wr.Top)
    $fullBmp = [Drawing.Bitmap]::new($winW, $winH, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $g = [Drawing.Graphics]::FromImage($fullBmp)
        $rendered = $false
        try {
            $hdc = $g.GetHdc()
            try { $rendered = [CloudSyncA3Native]::PrintWindow($Hwnd, $hdc, 2) }
            finally { $g.ReleaseHdc($hdc) }
            if (-not $rendered) {
                if ($env:CLOUDSYNC_ALLOW_CONTROLLED_EXPLORER_TEST -eq '1') { throw 'Explorer PrintWindow failed on controlled desktop' }
                $g.CopyFromScreen($wr.Left, $wr.Top, 0, 0, [Drawing.Size]::new($winW, $winH))
            }
        } finally { $g.Dispose() }

        if ($FullPngPath) {
            $fullBmp.Save($FullPngPath, [Drawing.Imaging.ImageFormat]::Png)
        }

        $relLeft = [int][Math]::Floor($ScreenBounds.Left) - $wr.Left
        $relTop = [int][Math]::Floor($ScreenBounds.Top) - $wr.Top
        $relRight = [int][Math]::Ceiling($ScreenBounds.Right) - $wr.Left
        $relBottom = [int][Math]::Ceiling($ScreenBounds.Bottom) - $wr.Top

        $clampedLeft = [Math]::Max(0, [Math]::Min($winW - 4, $relLeft))
        $clampedTop = [Math]::Max(0, [Math]::Min($winH - 4, $relTop))
        $clampedRight = [Math]::Max($clampedLeft + 4, [Math]::Min($winW, $relRight))
        $clampedBottom = [Math]::Max($clampedTop + 4, [Math]::Min($winH, $relBottom))
        $cropRect = [Drawing.Rectangle]::new($clampedLeft, $clampedTop, $clampedRight - $clampedLeft, $clampedBottom - $clampedTop)

        $cropBmp = $fullBmp.Clone($cropRect, $fullBmp.PixelFormat)
        try {
            $cropBmp.Save($CropPngPath, [Drawing.Imaging.ImageFormat]::Png)
            $pixelStats = Classify-StatusPixels $cropBmp
        } finally { $cropBmp.Dispose() }

        return [ordered]@{
            windowWidth = $winW
            windowHeight = $winH
            fullFile = if ($FullPngPath) { [IO.Path]::GetFileName($FullPngPath) } else { $null }
            fullSha256 = if ($FullPngPath) { (Get-FileHash -LiteralPath $FullPngPath -Algorithm SHA256).Hash } else { $null }
            cropFile = [IO.Path]::GetFileName($CropPngPath)
            cropSha256 = (Get-FileHash -LiteralPath $CropPngPath -Algorithm SHA256).Hash
            cropRect = [ordered]@{ left=$cropRect.Left; top=$cropRect.Top; width=$cropRect.Width; height=$cropRect.Height }
            pixels = $pixelStats
        }
    } finally { $fullBmp.Dispose() }
}

function Save-NativeStatusFrame($Window,[IntPtr]$Hwnd,[uint32]$ExpectedPid,[string]$Directory,$Expected,[string]$Path,[string]$TargetFileName='online.cloudsyncdemo') {
    $r=$Expected.bounds
    $left=[int][Math]::Floor([double]$r.Left)
    $top=[int][Math]::Floor([double]$r.Top)
    $width=[Math]::Max(4, [int][Math]::Ceiling([double]$r.Right)-$left)
    $height=[Math]::Max(4, [int][Math]::Ceiling([double]$r.Bottom)-$top)
    $current=Get-NativeStatusObservation $Window $Hwnd $ExpectedPid $Directory $TargetFileName
    if (!$current -or $current.source -cne $Expected.source -or $current.text -cne $Expected.text) {
        throw 'HOLD: visible Status cell changed before frame capture'
    }
    $saved = Save-ExplorerWindowAndCrop $Hwnd $r $null $Path
    return [ordered]@{
        file=[IO.Path]::GetFileName($Path);sha256=$saved.cropSha256
        text=$Expected.text;left=$left;top=$top;width=$width;height=$height
    }
}

function Capture-ExplorerFourViews($Window,[IntPtr]$Hwnd,[uint32]$ExpectedPid,[string]$Folder,[string]$TargetName,[string]$AnchorName,[string]$StateName,[string]$MatrixDir) {
    $views = @(
        @{ label='details';      title='详细信息'; mode=4; iconSize=0  },
        @{ label='large-icons';  title='大图标';   mode=1; iconSize=96 },
        @{ label='medium-icons'; title='中图标';   mode=1; iconSize=48 },
        @{ label='small-icons';  title='小图标';   mode=2; iconSize=16 }
    )
    $viewRecords = @()
    foreach ($v in $views) {
        [uint32]$ownerPid = 0
        if ([ExplorerInput]::GetAncestor([IntPtr]([long]$Window.HWND),2) -ne $Hwnd -or
            $Window.Document.Folder.Self.Path -ine $Folder -or
            ![ExplorerInput]::GetWindowThreadProcessId($Hwnd,[ref]$ownerPid) -or $ownerPid -ne $ExpectedPid) { throw 'Explorer matrix window changed' }
        $Window.Document.CurrentViewMode = [int]$v.mode
        if ($v.iconSize -gt 0) { $Window.Document.IconSize = [int]$v.iconSize }
        Start-Sleep -Milliseconds 180
        if ($v.mode -eq 4) {
            [void][CloudSyncA3Native]::EnableStatusColumns($Window)
            Start-Sleep -Milliseconds 120
        }
        # Select anchor item so target glyph has clean unselected background pixels
        if ($AnchorName) {
            $anchorItem = $Window.Document.Folder.ParseName($AnchorName)
            if ($anchorItem) { $Window.Document.SelectItem($anchorItem, 29); Start-Sleep -Milliseconds 80 }
        }
        [void][ExplorerInput]::SetForegroundWindow($Hwnd)

        $root = [Windows.Automation.AutomationElement]::FromHandle($Hwnd)
        $targetItem = $Window.Document.Folder.ParseName($TargetName)
        $displayNames = @([string]$targetItem.Name, $TargetName, [IO.Path]::GetFileNameWithoutExtension($TargetName)) | Select-Object -Unique
        $row = $null
        foreach ($dn in $displayNames) {
            $cond = New-Object System.Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty, $dn)
            $matches = @($root.FindAll([Windows.Automation.TreeScope]::Descendants, $cond) | Where-Object {
                $_.Current.ControlType -in @([Windows.Automation.ControlType]::ListItem, [Windows.Automation.ControlType]::DataItem)
            })
            if ($matches.Count -ge 1) { $row = $matches[0]; break }
        }
        if (-not $row) { throw "Target item $TargetName UIA row not found in view $($v.label)" }

        $rowRect = $row.Current.BoundingRectangle
        $statusCell = $null
        $uiaValue = ''
        $uiaName = ''
        $uiaAutomationId = ''
        foreach ($child in $row.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            try {
                if ($child.Current.AutomationId -eq 'System.StorageProviderUIStatus') {
                    $statusCell = $child
                    $uiaAutomationId = [string]$child.Current.AutomationId
                    $uiaName = [string]$child.Current.Name
                    $vp = $null
                    if ($child.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                        $uiaValue = [string]$vp.Current.Value
                    }
                    break
                }
            } catch {}
        }
        $cropBounds = if ($statusCell -and -not $statusCell.Current.BoundingRectangle.IsEmpty -and $statusCell.Current.BoundingRectangle.Width -ge 8) {
            $statusCell.Current.BoundingRectangle
        } else {
            $rowRect
        }

        $fullPng = Join-Path $MatrixDir ("{0}-{1}-full.png" -f $StateName, $v.label)
        $cropPng = Join-Path $MatrixDir ("{0}-{1}-crop.png" -f $StateName, $v.label)
        $imgProof = Save-ExplorerWindowAndCrop $Hwnd $cropBounds $fullPng $cropPng

        $viewRecords += [ordered]@{
            view = $v.label
            viewTitle = $v.title
            currentViewMode = [int]$Window.Document.CurrentViewMode
            iconSize = [int]$Window.Document.IconSize
            fullScreenshot = $imgProof.fullFile
            fullSha256 = $imgProof.fullSha256
            windowWidth = $imgProof.windowWidth
            windowHeight = $imgProof.windowHeight
            cropScreenshot = $imgProof.cropFile
            cropSha256 = $imgProof.cropSha256
            cropRect = $imgProof.cropRect
            pixels = $imgProof.pixels
            uia = [ordered]@{
                rowName = [string]$row.Current.Name
                rowAutomationId = [string]$row.Current.AutomationId
                rowBounds = [ordered]@{ left=[int]$rowRect.Left; top=[int]$rowRect.Top; width=[int]$rowRect.Width; height=[int]$rowRect.Height }
                statusAutomationId = $uiaAutomationId
                statusName = $uiaName
                statusValue = $uiaValue
            }
        }
    }
    # Restore Details view as baseline for next state transition observation
    $Window.Document.CurrentViewMode = 4
    Start-Sleep -Milliseconds 120
    [void][CloudSyncA3Native]::EnableStatusColumns($Window)
    return $viewRecords
}

function Query-WinRtSyncRootDual([string]$FolderPath) {
    $scriptText = @'
param([string]$TargetPath)
$ErrorActionPreference = 'Stop'
$null = [Windows.Storage.Provider.StorageProviderSyncRootManager, Windows.Storage.Provider, ContentType = WindowsRuntime]
$null = [Windows.Storage.StorageFolder, Windows.Storage, ContentType = WindowsRuntime]
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await-WinRt($op, [Type]$t) {
    $task = $asTaskGeneric.MakeGenericMethod($t).Invoke($null, @($op))
    $task.Wait()
    return $task.Result
}
$regBase = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager'
$matchedId = ''
$regPresent = $false
if (Test-Path $regBase) {
    foreach ($k in Get-ChildItem $regBase -ErrorAction SilentlyContinue) {
        $us = Join-Path $k.PSPath 'UserSyncRoots'
        if (Test-Path $us) {
            $props = Get-ItemProperty $us -ErrorAction SilentlyContinue
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Value -is [string] -and [IO.Path]::GetFullPath($p.Value).TrimEnd('\') -ieq [IO.Path]::GetFullPath($TargetPath).TrimEnd('\')) {
                    $matchedId = $k.PSChildName
                    $regPresent = $true
                }
            }
        }
    }
}
$folder = Await-WinRt ([Windows.Storage.StorageFolder]::GetFolderFromPathAsync($TargetPath)) ([Windows.Storage.StorageFolder])
$byFolderFound = $false; $byFolderHr = '0x00000000'; $byFolderId = ''; $byFolderProps = @()
try {
    $infoF = [Windows.Storage.Provider.StorageProviderSyncRootManager]::GetSyncRootInformationForFolder($folder)
    if ($infoF) {
        $byFolderFound = $true
        $byFolderId = [string]$infoF.Id
        if (-not $matchedId) { $matchedId = $byFolderId }
        foreach ($d in $infoF.CustomStateDefinitions) { $byFolderProps += [int]$d.Id }
    }
} catch {
    $hr = if ($_.Exception.InnerException) { $_.Exception.InnerException.HResult } else { $_.Exception.HResult }
    $byFolderHr = ('0x{0:X8}' -f ($hr -band 0xFFFFFFFF))
}
$byIdFound = $false; $byIdHr = '0x00000000'; $byIdId = ''; $byIdProps = @()
$queryId = if ($matchedId) { $matchedId } else { 'CloudSync!' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value + '!' + $TargetPath }
try {
    $infoI = [Windows.Storage.Provider.StorageProviderSyncRootManager]::GetSyncRootInformationForId($queryId)
    if ($infoI) {
        $byIdFound = $true
        $byIdId = [string]$infoI.Id
        foreach ($d in $infoI.CustomStateDefinitions) { $byIdProps += [int]$d.Id }
    }
} catch {
    $hr = if ($_.Exception.InnerException) { $_.Exception.InnerException.HResult } else { $_.Exception.HResult }
    $byIdHr = ('0x{0:X8}' -f ($hr -band 0xFFFFFFFF))
}
[ordered]@{
    registryPresent = $regPresent
    syncRootId = $matchedId
    byFolderFound = $byFolderFound
    byFolderHr = $byFolderHr
    byFolderId = $byFolderId
    byFolderPropertyIds = $byFolderProps
    byIdFound = $byIdFound
    byIdHr = $byIdHr
    byIdId = $byIdId
    byIdPropertyIds = $byIdProps
} | ConvertTo-Json -Compress -Depth 5
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("& { $scriptText } -TargetPath '$($FolderPath.Replace("'","''"))'"))
    $raw = & powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded
    if ($LASTEXITCODE -ne 0) { throw "WinRT sync-root query failed: $raw" }
    $jsonLine = @($raw -split "\r?\n" | Where-Object { $_.Trim().StartsWith('{') })[-1]
    $parsed = $jsonLine | ConvertFrom-Json
    $cfHr = [CloudSyncA3Native]::QueryCfSyncRootHr($FolderPath)
    return [ordered]@{
        registryPresent = [bool]$parsed.registryPresent
        syncRootId = [string]$parsed.syncRootId
        cfapiHr = ('0x{0:X8}' -f $cfHr)
        cfapiRegistered = ($cfHr -eq 0)
        winrtByIdFound = [bool]$parsed.byIdFound
        winrtByIdHr = [string]$parsed.byIdHr
        winrtByIdPropertyIds = @($parsed.byIdPropertyIds)
        winrtByFolderFound = [bool]$parsed.byFolderFound
        winrtByFolderHr = [string]$parsed.byFolderHr
        winrtByFolderPropertyIds = @($parsed.byFolderPropertyIds)
    }
}

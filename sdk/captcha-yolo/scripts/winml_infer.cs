// winml_infer.cs - actual Windows ML (Windows.AI.MachineLearning) inference probe
// for the shipped nwafu-captcha-yolo.onnx YOLO11n image-captcha model.
//
// Unlike winml_probe.ps1 (which only calls LearningModel.LoadFromFilePath), this
// probe creates a LearningModelSession on a chosen WinML device (Cpu / Default /
// DirectX / DirectXHighPerformance / DirectXMinPower), feeds a real captcha
// image through the exact Ultralytics letterbox preprocessing (192x192, RGB,
// pad=114, /255, NCHW), calls LearningModelSession.Evaluate, and decodes the raw
// [1,59,756] output with the same 4-slot YOLO decode as scripts/predict.py and
// native/src/lib.rs.  Output is JSON on stdout; diagnostics/errors also go to
// stderr.  Exit code 0 = inference OK, 1 = failure (error/HRESULT included).
//
// Build (done automatically by winml_infer.ps1) with the .NET Framework C# 5
// compiler against the Windows SDK WinMD projection:
//   csc.exe /target:exe /platform:x64 /out:winml_infer.exe
//       /r:Windows.winmd /r:System.Runtime.WindowsRuntime.dll
//       /r:System.Drawing.dll winml_infer.cs
//
// No NuGet package and no Python are required.  This uses the Windows ML
// runtime shipped with Windows 10 1809+ / Windows 11 / Server 2025
// (C:\Windows\System32\Windows.AI.MachineLearning.dll).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Windows.AI.MachineLearning;

// ---- DXGI adapter enumeration (only used to map WinML AdapterId -> GPU name) ----
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct DXGI_ADAPTER_DESC1
{
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Description;
    public uint VendorId; public uint DeviceId; public uint SubSysId; public uint Revision;
    public ulong DedicatedVideoMemory; public ulong DedicatedSystemMemory; public ulong SharedSystemMemory;
    public long AdapterLuid; public uint Flags;
}

[ComImport, Guid("29038f61-3839-4626-91fd-086879011a05"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IDXGIAdapter1
{
    [PreserveSig] int SetPrivateData(ref Guid Name, uint DataSize, IntPtr pData);
    [PreserveSig] int SetPrivateDataInterface(ref Guid Name, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
    [PreserveSig] int GetPrivateData(ref Guid Name, ref uint pDataSize, IntPtr pData);
    [PreserveSig] int GetParent(ref Guid riid, out IntPtr ppParent);
    [PreserveSig] int EnumOutputs(uint Output, out IntPtr ppOutput);
    [PreserveSig] int GetDesc(IntPtr pDesc);
    [PreserveSig] int CheckInterfaceSupport(ref Guid InterfaceName, out long pUMDVersion);
    [PreserveSig] int GetDesc1(out DXGI_ADAPTER_DESC1 pDesc);
}

[ComImport, Guid("770aae78-f26f-4dba-a829-253c83d1b387"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IDXGIFactory1
{
    [PreserveSig] int SetPrivateData(ref Guid Name, uint DataSize, IntPtr pData);
    [PreserveSig] int SetPrivateDataInterface(ref Guid Name, [MarshalAs(UnmanagedType.IUnknown)] object pUnknown);
    [PreserveSig] int GetPrivateData(ref Guid Name, ref uint pDataSize, IntPtr pData);
    [PreserveSig] int GetParent(ref Guid riid, out IntPtr ppParent);
    [PreserveSig] int EnumAdapters(uint Adapter, out IntPtr ppAdapter);
    [PreserveSig] int MakeWindowAssociation(IntPtr WindowHandle, uint Flags);
    [PreserveSig] int GetWindowAssociation(out IntPtr pWindowHandle);
    [PreserveSig] int CreateSwapChain(IntPtr pDevice, IntPtr pDesc, out IntPtr ppSwapChain);
    [PreserveSig] int CreateSoftwareAdapter(IntPtr Module, out IntPtr ppAdapter);
    [PreserveSig] int EnumAdapters1(uint Adapter, out IDXGIAdapter1 ppAdapter);
    [PreserveSig] bool IsCurrent();
}

internal static class WinMLInfer
{
    private const int InputSize = 192;
    private const int NumClasses = 55;
    private const int NumAnchors = 756;
    private const int OutputChannels = 59;

    // Class id -> character, exactly Ultralytics metadata names {0..54}.
    private static readonly string[] Names = new string[]
    {
        "2", "3", "4", "5", "6", "7", "8", "9",
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "m", "n", "p", "q", "r",
        "s", "t", "u", "v", "w", "x", "y",
        "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "P", "Q",
        "R", "S", "T", "U", "V", "W", "X", "Y"
    };

    private static readonly double[] SlotBounds = new double[] { 21.5, 41.5, 61.0 };
    private const string Charset = "23456789abcdefghijkmnpqrstuvwxyABCDEFGHIJKLMNPQRSTUVWXY";

    private class AdapterInfo
    {
        public int Index; public uint LowPart; public int HighPart; public string Name; public string VendorId;
        public string DeviceId; public ulong DedicatedVideoMemory; public ulong SharedSystemMemory; public uint Flags;
    }

    [DllImport("dxgi.dll", ExactSpelling = true)]
    private static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr ppFactory);

    private static List<AdapterInfo> ListAdapters()
    {
        List<AdapterInfo> list = new List<AdapterInfo>();
        Guid iid = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
        IntPtr p;
        int hr = CreateDXGIFactory1(ref iid, out p);
        if (hr != 0) throw new Exception("CreateDXGIFactory1 failed HRESULT=0x" + hr.ToString("X8"));
        IDXGIFactory1 f = (IDXGIFactory1)Marshal.GetObjectForIUnknown(p);
        for (uint i = 0; i < 32; i++)
        {
            IDXGIAdapter1 a;
            if (f.EnumAdapters1(i, out a) != 0) break;
            DXGI_ADAPTER_DESC1 d;
            if (a.GetDesc1(out d) != 0) continue;
            long luid = d.AdapterLuid;
            AdapterInfo ai = new AdapterInfo();
            ai.Index = (int)i;
            ai.LowPart = (uint)(luid & 0xFFFFFFFF);
            ai.HighPart = (int)(luid >> 32);
            ai.Name = d.Description;
            ai.VendorId = "0x" + d.VendorId.ToString("X4");
            ai.DeviceId = "0x" + d.DeviceId.ToString("X4");
            ai.DedicatedVideoMemory = d.DedicatedVideoMemory;
            ai.SharedSystemMemory = d.SharedSystemMemory;
            ai.Flags = d.Flags;
            list.Add(ai);
        }
        return list;
    }

    private static string AdaptersJson(List<AdapterInfo> adapters)
    {
        if (adapters == null) return "null";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < adapters.Count; i++)
        {
            AdapterInfo a = adapters[i];
            if (i > 0) sb.Append(',');
            sb.Append("{\"index\":").Append(a.Index).Append(",\"luid\":\"").Append(a.HighPart).Append(':').Append(a.LowPart).Append('"');
            sb.Append(",\"low_hex\":\"0x").Append(a.LowPart.ToString("X8")).Append('"');
            sb.Append(",\"name\":").Append(J(a.Name));
            sb.Append(",\"vendor_id\":").Append(J(a.VendorId)).Append(",\"device_id\":").Append(J(a.DeviceId));
            sb.Append(",\"dedicated_video_memory_mb\":").Append((a.DedicatedVideoMemory / 1048576UL).ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"shared_system_memory_mb\":").Append((a.SharedSystemMemory / 1048576UL).ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"flags\":\"0x").Append(a.Flags.ToString("X")).Append("\"}");
        }
        return sb.Append(']').ToString();
    }

    private static int Main(string[] args)
    {
        string modelPath = null;
        string device = "cpu";
        string outPath = null;
        int repeat = 1;
        int rawValues = 16;
        bool textOnly = false;
        bool listAdapters = false;
        List<string> images = new List<string>();

        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (a == "--model" && i + 1 < args.Length) { modelPath = args[++i]; }
            else if (a == "--device" && i + 1 < args.Length) { device = args[++i]; }
            else if (a == "--out" && i + 1 < args.Length) { outPath = args[++i]; }
            else if (a == "--repeat" && i + 1 < args.Length) { repeat = int.Parse(args[++i], CultureInfo.InvariantCulture); }
            else if (a == "--raw-values" && i + 1 < args.Length) { rawValues = int.Parse(args[++i], CultureInfo.InvariantCulture); }
            else if (a == "--json") { textOnly = false; }
            else if (a == "--text") { textOnly = true; }
            else if (a == "--list-adapters") { listAdapters = true; }
            else if (a == "-h" || a == "--help")
            {
                Console.WriteLine("winml_infer <IMAGE>... --model <onnx> [--device cpu|default|directx|directx-high|directx-min] [--repeat N] [--out file.json] [--text]");
                return 0;
            }
            else if (a.StartsWith("--")) { return Fail("unknown option: " + a, device, modelPath, null); }
            else { images.Add(a); }
        }

        if (listAdapters)
        {
            try
            {
                Console.WriteLine("{\"ok\":true,\"dxgi_adapters\":" + AdaptersJson(ListAdapters()) + "}");
                return 0;
            }
            catch (Exception ex) { return Fail(ex, device, modelPath, null); }
        }
        if (string.IsNullOrEmpty(modelPath)) { modelPath = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "..", "models", "nwafu-captcha-yolo.onnx")); }
        if (images.Count == 0) { return Fail("no input image given", device, modelPath, null); }
        repeat = Math.Max(1, repeat);

        LearningModelDeviceKind kind;
        switch (device.ToLowerInvariant())
        {
            case "cpu": kind = LearningModelDeviceKind.Cpu; break;
            case "default": kind = LearningModelDeviceKind.Default; break;
            case "directx":
            case "dml": kind = LearningModelDeviceKind.DirectX; break;
            case "directx-high": kind = LearningModelDeviceKind.DirectXHighPerformance; break;
            case "directx-min": kind = LearningModelDeviceKind.DirectXMinPower; break;
            default: return Fail("unknown device '" + device + "' (expected cpu|default|directx|directx-high|directx-min)", device, modelPath, null);
        }

        var wall = Stopwatch.StartNew();
        try
        {
            if (!File.Exists(modelPath)) { return Fail("model not found: " + modelPath, device, modelPath, null); }
            List<AdapterInfo> adapters = null;
            string dxgiError = null;
            try { adapters = ListAdapters(); } catch (Exception ex) { dxgiError = ex.Message; }

            // WinML load (the previous probe only verified this step).
            LearningModel model = LearningModel.LoadFromFilePath(modelPath);
            string modelName = model.Name;

            // Session creation selects the WinML execution device.  DirectX* kinds
            // create a Direct3D12/DirectML device; Cpu uses the CPU EP built into
            // the Windows ML runtime.  Failures are reported with HRESULT.
            LearningModelDevice lmd = new LearningModelDevice(kind);
            string adapterId = null;
            string adapterHighLow = null;
            string hasD3D11Device = null;
            string adapterName = null;
            try
            {
                var aid = lmd.AdapterId;
                adapterId = "0x" + aid.LowPart.ToString("X8");
                adapterHighLow = aid.HighPart.ToString(CultureInfo.InvariantCulture) + ":" + aid.LowPart.ToString(CultureInfo.InvariantCulture);
                if (adapters != null)
                {
                    foreach (AdapterInfo ai in adapters) { if (ai.LowPart == aid.LowPart && ai.HighPart == aid.HighPart) { adapterName = ai.Name; break; } }
                }
            }
            catch (Exception ex) { adapterId = "unavailable: " + ex.Message; }
            try { hasD3D11Device = (lmd.Direct3D11Device != null).ToString().ToLowerInvariant(); }
            catch (Exception ex) { hasD3D11Device = "unavailable: " + ex.Message; }

            var swSession = Stopwatch.StartNew();
            LearningModelSession session = new LearningModelSession(model, lmd);
            swSession.Stop();

            var swFirst = Stopwatch.StartNew();
            var results = new List<string>();
            double firstEvalMs = -1;
            double firstPreprocessMs = -1;
            double totalEvalMs = 0;
            int evalCount = 0;

            foreach (string imagePath in images)
            {
                if (!File.Exists(imagePath)) { return Fail("image not found: " + imagePath, device, modelPath, null); }
                var swPre = Stopwatch.StartNew();
                float[] input;
                int origW, origH, padX, padY;
                double scale;
                Preprocess(imagePath, out input, out origW, out origH, out padX, out padY, out scale);
                swPre.Stop();

                // One session + one binding per image (binding is cleared/reused per eval).
                LearningModelBinding binding = new LearningModelBinding(session);
                TensorFloat inputTensor = TensorFloat.CreateFromShapeArrayAndDataArray(
                    new long[] { 1, 3, InputSize, InputSize }, input);
                binding.Bind("images", inputTensor);

                LearningModelEvaluationResult eval = null;
                double evalMs = 0;
                float[] raw = null;
                string outputName = null;
                long[] outShape = null;

                var swEval = Stopwatch.StartNew();
                for (int r = 0; r < repeat; r++)
                {
                    eval = session.Evaluate(binding, "winml-probe-" + device);
                    if (!eval.Succeeded) { return Fail("Evaluate returned Succeeded=false, ErrorStatus=" + eval.ErrorStatus, device, modelPath, null); }
                }
                swEval.Stop();
                evalMs = swEval.Elapsed.TotalMilliseconds / repeat;
                totalEvalMs += evalMs;
                evalCount++;

                foreach (KeyValuePair<string, object> kv in eval.Outputs)
                {
                    if (kv.Key == "output0" || outputName == null) { outputName = kv.Key; }
                    if (kv.Key == "output0")
                    {
                        TensorFloat ot = kv.Value as TensorFloat;
                        if (ot == null) { return Fail("output0 is not TensorFloat: " + (kv.Value == null ? "null" : kv.Value.GetType().FullName), device, modelPath, null); }
                        outShape = ShapeToArray(ot.Shape);
                        var view = ot.GetAsVectorView();
                        raw = new float[view.Count];
                        for (int q = 0; q < view.Count; q++) raw[q] = view[q];
                    }
                }
                if (raw == null) { return Fail("Evaluate produced no TensorFloat output0; keys=" + JoinKeys(eval.Outputs), device, modelPath, null); }
                if (raw.Length != OutputChannels * NumAnchors)
                {
                    return Fail("unexpected output length " + raw.Length + " (expected " + (OutputChannels * NumAnchors) + "), shape=" + JoinLongs(outShape), device, modelPath, null);
                }

                if (evalCount == 1)
                {
                    firstEvalMs = evalMs;
                    firstPreprocessMs = swPre.Elapsed.TotalMilliseconds;
                }

                DecodeResult dec;
                byte[] rawBytes = new byte[raw.Length * 4];
                Buffer.BlockCopy(raw, 0, rawBytes, 0, rawBytes.Length);
                string rawSha;
                using (SHA256 sha = SHA256.Create()) { rawSha = ToHex(sha.ComputeHash(rawBytes)); }
                dec = Decode(raw, origW, origH, padX, padY, scale);

                if (textOnly)
                {
                    results.Add(dec.Text);
                }
                else
                {
                    StringBuilder sb = new StringBuilder();
                    sb.Append("{\"image\":").Append(J(imagePath));
                    sb.Append(",\"image_sha256\":").Append(J(FileSha256(imagePath)));
                    sb.Append(",\"image_size\":[").Append(origW).Append(',').Append(origH).Append(']');
                    sb.Append(",\"letterbox\":{\"input\":").Append(InputSize).Append(",\"scale\":").Append(F(scale, 8)).Append(",\"pad\":[").Append(padX).Append(',').Append(padY).Append("],\"pad_value\":114,\"resize\":\"PIL-like separable bilinear\",\"layout\":\"NCHW RGB /255\"}");
                    sb.Append(",\"input_shape\":[1,3,192,192]");
                    sb.Append(",\"output_name\":").Append(J(outputName)).Append(",\"output_shape\":");
                    AppendLongs(sb, outShape);
                    sb.Append(",\"eval_ms\":").Append(F(evalMs, 3));
                    sb.Append(",\"preprocess_ms\":").Append(F(swPre.Elapsed.TotalMilliseconds, 3));
                    sb.Append(",\"text\":").Append(J(dec.Text));
                    sb.Append(",\"confidence\":").Append(F(dec.Confidence, 5));
                    sb.Append(",\"min_confidence\":").Append(F(dec.MinConfidence, 5));
                    sb.Append(",\"chars\":[");
                    for (int c = 0; c < dec.Chars.Count; c++)
                    {
                        if (c > 0) sb.Append(',');
                        SlotChar sc = dec.Chars[c];
                        sb.Append("{\"slot\":").Append(sc.Slot).Append(",\"char\":").Append(J(sc.Char)).Append(",\"confidence\":").Append(F(sc.Confidence, 5));
                        sb.Append(",\"bbox\":[").Append(F(sc.BBox[0], 2)).Append(',').Append(F(sc.BBox[1], 2)).Append(',').Append(F(sc.BBox[2], 2)).Append(',').Append(F(sc.BBox[3], 2)).Append("]}");
                    }
                    sb.Append("],\"raw_head\":[");
                    int headN = Math.Min(rawValues, raw.Length);
                    for (int k = 0; k < headN; k++) { if (k > 0) sb.Append(','); sb.Append(raw[k].ToString("R", CultureInfo.InvariantCulture)); }
                    sb.Append("],\"raw_min\":").Append(MinMax(raw, true).ToString("R", CultureInfo.InvariantCulture));
                    sb.Append(",\"raw_max\":").Append(MinMax(raw, false).ToString("R", CultureInfo.InvariantCulture));
                    sb.Append(",\"raw_sum\":").Append(RoundTrip(Sum(raw)));
                    sb.Append(",\"raw_sha256\":").Append(J(rawSha)).Append('}');
                    results.Add(sb.ToString());
                }
            }
            swFirst.Stop();
            wall.Stop();

            if (textOnly)
            {
                foreach (string t in results) Console.WriteLine(t);
                return 0;
            }

            if (!string.IsNullOrEmpty(outPath))
            {
                // A single-image invocation with --out writes the result object
                // directly; multi-image writes the envelope.
            }

            StringBuilder o = new StringBuilder();
            o.Append("{\"ok\":true,\"api\":\"Windows.AI.MachineLearning.LearningModelSession.Evaluate\"");
            o.Append(",\"model\":{\"path\":").Append(J(Path.GetFullPath(modelPath))).Append(",\"file\":").Append(J(Path.GetFileName(modelPath))).Append(",\"sha256\":").Append(J(FileSha256(modelPath))).Append(",\"name\":").Append(J(modelName)).Append(",\"domain\":").Append(J(model.Domain)).Append(",\"version\":").Append(model.Version).Append('}');
            o.Append(",\"device_requested\":").Append(J(device));
            o.Append(",\"winml_device_kind\":").Append(J(kind.ToString()));
            o.Append(",\"adapter_id\":").Append(J(adapterId));
            o.Append(",\"adapter_high_low\":").Append(J(adapterHighLow));
            o.Append(",\"adapter_name\":").Append(J(adapterName));
            o.Append(",\"has_d3d11_device\":").Append(hasD3D11Device == null ? "null" : hasD3D11Device);
            o.Append(",\"dxgi_adapters\":").Append(AdaptersJson(adapters));
            o.Append(",\"dxgi_error\":").Append(J(dxgiError));
            o.Append(",\"session_create_ms\":").Append(F(swSession.Elapsed.TotalMilliseconds, 3));
            o.Append(",\"first_eval_ms\":").Append(F(firstEvalMs, 3));
            o.Append(",\"first_preprocess_ms\":").Append(F(firstPreprocessMs, 3));
            o.Append(",\"repeat\":").Append(repeat);
            o.Append(",\"mean_eval_ms\":").Append(F(totalEvalMs / Math.Max(1, evalCount), 3));
            o.Append(",\"wall_ms\":").Append(F(wall.Elapsed.TotalMilliseconds, 3));
            o.Append(",\"peak_working_set_mb\":").Append(F(Process.GetCurrentProcess().PeakWorkingSet64 / 1048576.0, 3));
            o.Append(",\"results\":[").Append(string.Join(",", results.ToArray())).Append("]}");
            string json = o.ToString();
            if (!string.IsNullOrEmpty(outPath))
            {
                string dir = Path.GetDirectoryName(Path.GetFullPath(outPath));
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                File.WriteAllText(outPath, json + "\n", new UTF8Encoding(false));
            }
            Console.WriteLine(json);
            return 0;
        }
        catch (Exception ex)
        {
            return Fail(ex, device, modelPath, wall);
        }
    }

    // ---- preprocessing (mirrors scripts/predict.py letterbox) -------------------
    private static void Preprocess(string path, out float[] input, out int w, out int h, out int padX, out int padY, out double scale)
    {
        byte[] rgb;
        using (Bitmap src = new Bitmap(path))
        {
            w = src.Width;
            h = src.Height;
            using (Bitmap bmp = new Bitmap(w, h, PixelFormat.Format24bppRgb))
            {
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    g.CompositingMode = System.Drawing.Drawing2D.CompositingMode.SourceCopy;
                    g.DrawImage(src, new Rectangle(0, 0, w, h), new Rectangle(0, 0, w, h), GraphicsUnit.Pixel);
                }
                rgb = ReadRgb(bmp);
            }
        }
        scale = Math.Min((double)InputSize / w, (double)InputSize / h);
        int nw = Math.Max(1, (int)Math.Round(w * scale, MidpointRounding.AwayFromZero));
        int nh = Math.Max(1, (int)Math.Round(h * scale, MidpointRounding.AwayFromZero));
        if (nw > InputSize) nw = InputSize;
        if (nh > InputSize) nh = InputSize;
        padX = (InputSize - nw) / 2;
        padY = (InputSize - nh) / 2;

        byte[] resized = ResizeBilinear(rgb, w, h, nw, nh);
        input = new float[3 * InputSize * InputSize];
        for (int i = 0; i < input.Length; i++) input[i] = 114.0f / 255.0f;
        for (int y = 0; y < nh; y++)
        {
            int dy = y + padY;
            for (int x = 0; x < nw; x++)
            {
                int si = (y * nw + x) * 3;
                int di = dy * InputSize + x + padX;
                input[0 * InputSize * InputSize + di] = resized[si] / 255.0f;
                input[1 * InputSize * InputSize + di] = resized[si + 1] / 255.0f;
                input[2 * InputSize * InputSize + di] = resized[si + 2] / 255.0f;
            }
        }
    }

    private static byte[] ReadRgb(Bitmap bmp)
    {
        int w = bmp.Width, h = bmp.Height;
        BitmapData bd = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
        try
        {
            byte[] raw = new byte[bd.Stride * h];
            Marshal.Copy(bd.Scan0, raw, 0, raw.Length);
            byte[] rgb = new byte[w * h * 3];
            for (int y = 0; y < h; y++)
            {
                int ro = y * bd.Stride;
                for (int x = 0; x < w; x++)
                {
                    int so = ro + x * 3;
                    int di = (y * w + x) * 3;
                    rgb[di] = raw[so + 2];
                    rgb[di + 1] = raw[so + 1];
                    rgb[di + 2] = raw[so];
                }
            }
            return rgb;
        }
        finally { bmp.UnlockBits(bd); }
    }

    // Separable triangle-filter resampling equivalent to PIL Image.resize(BILINEAR)
    // for the 80x30 -> 192x72 upscale used by the captcha (weights normalized,
    // intermediate rounded to uint8 like PIL's two-pass uint8 resampler).
    private static byte[] ResizeBilinear(byte[] rgb, int w, int h, int nw, int nh)
    {
        Weight[][] wx = Weights(w, nw);
        Weight[][] wy = Weights(h, nh);
        byte[] tmp = new byte[nw * h * 3];
        // horizontal pass (uses absolute source index stored via Weights offsets)
        for (int y = 0; y < h; y++)
        {
            for (int x = 0; x < nw; x++)
            {
                double r = 0, g = 0, b = 0;
                for (int k = 0; k < wx[x].Length; k++)
                {
                    int sx = wx[x][k].Index;
                    double wt = wx[x][k].W;
                    int si = (y * w + sx) * 3;
                    r += rgb[si] * wt; g += rgb[si + 1] * wt; b += rgb[si + 2] * wt;
                }
                int di = (y * nw + x) * 3;
                tmp[di] = Clip(r); tmp[di + 1] = Clip(g); tmp[di + 2] = Clip(b);
            }
        }
        byte[] outp = new byte[nw * nh * 3];
        for (int y = 0; y < nh; y++)
        {
            for (int x = 0; x < nw; x++)
            {
                double r = 0, g = 0, b = 0;
                for (int k = 0; k < wy[y].Length; k++)
                {
                    int sy = wy[y][k].Index;
                    double wt = wy[y][k].W;
                    int si = (sy * nw + x) * 3;
                    r += tmp[si] * wt; g += tmp[si + 1] * wt; b += tmp[si + 2] * wt;
                }
                int di = (y * nw + x) * 3;
                outp[di] = Clip(r); outp[di + 1] = Clip(g); outp[di + 2] = Clip(b);
            }
        }
        return outp;
    }

    private struct Weight { public int Index; public double W; }

    private static Weight[][] Weights(int inSize, int outSize)
    {
        double scale = (double)inSize / outSize;
        double filterscale = scale < 1.0 ? 1.0 : scale;
        const double support = 1.0; // bilinear filter support
        double sup = support * filterscale;
        Weight[][] result = new Weight[outSize][];
        for (int xx = 0; xx < outSize; xx++)
        {
            double center = (xx + 0.5) * scale;
            int xmin = (int)Math.Truncate(center - sup + 0.5);
            if (xmin < 0) xmin = 0;
            int xmax = (int)Math.Truncate(center + sup + 0.5);
            if (xmax > inSize) xmax = inSize;
            if (xmax <= xmin) { xmax = Math.Min(inSize, xmin + 1); }
            List<Weight> list = new List<Weight>();
            double ww = 0.0;
            for (int x = xmin; x < xmax; x++)
            {
                double d = Math.Abs((x + 0.5 - center) / filterscale);
                double w = d < 1.0 ? 1.0 - d : 0.0;
                if (w != 0.0) { list.Add(new Weight { Index = x, W = w }); ww += w; }
            }
            Weight[] arr = new Weight[list.Count];
            for (int k = 0; k < arr.Length; k++) { arr[k] = list[k]; arr[k].W = list[k].W / ww; }
            result[xx] = arr;
        }
        return result;
    }

    private static byte Clip(double v)
    {
        if (v < 0) v = 0;
        if (v > 255) v = 255;
        return (byte)Math.Floor(v + 0.5);
    }

    // ---- YOLO slot decode (mirrors scripts/predict.py) --------------------------
    private class SlotChar { public int Slot; public string Char; public double Confidence; public double[] BBox; }
    private class DecodeResult { public string Text; public double Confidence; public double MinConfidence; public List<SlotChar> Chars = new List<SlotChar>(); }

    private static DecodeResult Decode(float[] raw, int w, int h, int padX, int padY, double scale)
    {
        double sMin = double.MaxValue, sMax = double.MinValue;
        for (int j = 0; j < NumAnchors; j++)
        {
            for (int c = 0; c < NumClasses; c++)
            {
                double s = raw[(4 + c) * NumAnchors + j];
                if (s < sMin) sMin = s;
                if (s > sMax) sMax = s;
            }
        }
        // Ultralytics exported head already applies sigmoid; guard for logits.
        bool needSigmoid = sMax > 1.5 || sMin < -0.01;
        double[] bestScore = new double[NumAnchors];
        int[] bestCls = new int[NumAnchors];
        for (int j = 0; j < NumAnchors; j++)
        {
            int bi = 0;
            double bs = raw[(4 + 0) * NumAnchors + j];
            for (int c = 1; c < NumClasses; c++)
            {
                double s = raw[(4 + c) * NumAnchors + j];
                if (s > bs) { bs = s; bi = c; }
            }
            if (needSigmoid) bs = 1.0 / (1.0 + Math.Exp(-Math.Max(-60.0, Math.Min(60.0, bs))));
            bestScore[j] = bs;
            bestCls[j] = bi;
        }

        DecodeResult res = new DecodeResult();
        double confSum = 0.0, confMin = double.MaxValue;
        for (int slot = 0; slot < 4; slot++)
        {
            int sel = -1; double selScore = -1.0;
            for (int j = 0; j < NumAnchors; j++)
            {
                double cx = raw[0 * NumAnchors + j];
                double cxSrc = (cx - padX) / scale;
                int slotOf = 0;
                for (int b = 0; b < SlotBounds.Length; b++) { if (cxSrc >= SlotBounds[b]) slotOf++; }
                if (slotOf != slot) continue;
                if (bestScore[j] > selScore) { selScore = bestScore[j]; sel = j; }
            }
            SlotChar sc = new SlotChar();
            sc.Slot = slot;
            if (sel < 0) { sc.Char = "?"; sc.Confidence = 0.0; sc.BBox = new double[] { 0, 0, 0, 0 }; }
            else
            {
                sc.Char = Names[bestCls[sel]];
                sc.Confidence = bestScore[sel];
                double cx = raw[0 * NumAnchors + sel], cy = raw[1 * NumAnchors + sel];
                double bw = raw[2 * NumAnchors + sel], bh = raw[3 * NumAnchors + sel];
                double x0 = (cx - bw / 2 - padX) / scale;
                double y0 = (cy - bh / 2 - padY) / scale;
                double x1 = (cx + bw / 2 - padX) / scale;
                double y1 = (cy + bh / 2 - padY) / scale;
                x0 = Math.Max(0.0, Math.Min(w, x0)); y0 = Math.Max(0.0, Math.Min(h, y0));
                x1 = Math.Max(0.0, Math.Min(w, x1)); y1 = Math.Max(0.0, Math.Min(h, y1));
                sc.BBox = new double[] { Math.Round(x0, 2), Math.Round(y0, 2), Math.Round(x1, 2), Math.Round(y1, 2) };
            }
            confSum += sc.Confidence;
            if (sc.Confidence < confMin) confMin = sc.Confidence;
            res.Chars.Add(sc);
        }
        StringBuilder t = new StringBuilder();
        foreach (SlotChar sc in res.Chars) t.Append(sc.Char);
        res.Text = t.ToString();
        res.Confidence = Math.Round(confSum / 4.0, 5);
        res.MinConfidence = Math.Round(confMin, 5);
        return res;
    }

    // ---- helpers ----------------------------------------------------------------
    private static long[] ShapeToArray(IReadOnlyList<long> shape)
    {
        long[] a = new long[shape.Count];
        for (int i = 0; i < a.Length; i++) a[i] = shape[i];
        return a;
    }

    private static string JoinLongs(long[] a) { return a == null ? "null" : string.Join("x", Array.ConvertAll(a, v => v.ToString(CultureInfo.InvariantCulture))); }
    private static void AppendLongs(StringBuilder sb, long[] a)
    {
        if (a == null) { sb.Append("null"); return; }
        sb.Append('[');
        for (int i = 0; i < a.Length; i++) { if (i > 0) sb.Append(','); sb.Append(a[i].ToString(CultureInfo.InvariantCulture)); }
        sb.Append(']');
    }
    private static string JoinKeys(IReadOnlyDictionary<string, object> d)
    {
        List<string> ks = new List<string>();
        foreach (KeyValuePair<string, object> kv in d) ks.Add(kv.Key);
        return string.Join(",", ks.ToArray());
    }

    private static double MinMax(float[] raw, bool min)
    {
        double v = min ? double.MaxValue : double.MinValue;
        foreach (float f in raw) { if (min ? f < v : f > v) v = f; }
        return v;
    }
    private static double Sum(float[] raw) { double s = 0; foreach (float f in raw) s += f; return s; }
    private static string RoundTrip(double v) { return v.ToString("R", CultureInfo.InvariantCulture); }
    private static string F(double v, int digits) { return Math.Round(v, digits).ToString("F" + digits.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture); }
    private static string ToHex(byte[] b) { StringBuilder s = new StringBuilder(b.Length * 2); foreach (byte x in b) s.Append(x.ToString("x2")); return s.ToString(); }
    private static string FileSha256(string path)
    {
        using (SHA256 sha = SHA256.Create())
        using (FileStream fs = File.OpenRead(path)) { return ToHex(sha.ComputeHash(fs)); }
    }
    private static string J(string s)
    {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        foreach (char c in s)
        {
            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else sb.Append(c);
                    break;
            }
        }
        return sb.Append('"').ToString();
    }

    private static int Fail(string message, string device, string modelPath, Stopwatch wall)
    {
        string detail = SerializeException(new Exception(message));
        return EmitFailure(detail, device, modelPath, wall);
    }
    private static int Fail(Exception ex, string device, string modelPath, Stopwatch wall)
    {
        return EmitFailure(SerializeException(ex), device, modelPath, wall);
    }
    private static string SerializeException(Exception ex)
    {
        StringBuilder sb = new StringBuilder();
        Exception e = ex;
        int depth = 0;
        while (e != null && depth < 8)
        {
            if (depth > 0) sb.Append(" | inner: ");
            sb.Append(e.GetType().FullName).Append(": ").Append(e.Message);
            sb.Append(" [HRESULT=0x").Append(e.HResult.ToString("X8")).Append(']');
            e = e.InnerException; depth++;
        }
        return sb.ToString();
    }
    private static int EmitFailure(string detail, string device, string modelPath, Stopwatch wall)
    {
        string json = "{\"ok\":false,\"api\":\"Windows.AI.MachineLearning.LearningModelSession.Evaluate\",\"device_requested\":" + J(device)
            + ",\"model_path\":" + J(modelPath) + ",\"error\":" + J(detail) + ",\"wall_ms\":" + (wall == null ? "null" : wall.Elapsed.TotalMilliseconds.ToString("0.###", CultureInfo.InvariantCulture)) + "}";
        Console.Error.WriteLine(json);
        Console.WriteLine(json);
        return 1;
    }
}

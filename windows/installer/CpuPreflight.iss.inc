#if AppArch == "x64"
[CustomMessages]
english.Avx2Title=CloudSync x64 requires AVX2
english.Avx2Unavailable=Windows did not report AVX2 support. Setup cannot continue. If you are using a virtual machine, check that AVX2 is available to the guest.
english.Avx2Unknown=This version of Windows cannot verify AVX2 support. To install CloudSync x64, update to Windows 10 version 2004 (build 19041) or later.
#ifndef CloudSyncEnglishOnly
chinesesimplified.Avx2Title=CloudSync x64 需要 AVX2 指令集
chinesesimplified.Avx2Unavailable=Windows 未报告 AVX2 支持，无法继续安装。如果您使用虚拟机，请检查虚拟机是否已启用 AVX2。
chinesesimplified.Avx2Unknown=此版本的 Windows 无法验证 AVX2 支持。要安装 CloudSync x64，请先升级到 Windows 10 版本 2004（内部版本 19041）或更高版本。
#endif

[Code]
const
  PF_AVX2_INSTRUCTIONS_AVAILABLE = 40;
  Avx2FirstWindowsBuild = 19041;

function CSIsProcessorFeaturePresent(Feature: DWORD): LongInt;
external 'IsProcessorFeaturePresent@kernel32.dll stdcall setuponly';

{ Older Windows returns zero even on capable hardware. AVX state alone does
  not establish AVX2. Never probe by launching a staged application. }
function CheckAvx2Support(Build: DWORD; Available: Boolean): Boolean;
var
  Reason: String;
begin
  Result := False;
  if Build < Avx2FirstWindowsBuild then
    Reason := 'Avx2Unknown'
  else if not Available then
    Reason := 'Avx2Unavailable'
  else begin
    Result := True;
    exit;
  end;
  Log('CS_INSTALL blocked=' + Reason + ' build=' + IntToStr(Build) + ' ' + CustomMessage(Reason));
  if not WizardSilent then
    TaskDialogMsgBox(CustomMessage('Avx2Title'), CustomMessage(Reason), mbError, MB_OK, [], 0);
end;
#endif

[Code]
function InstallerCpuSupported(): Boolean;
#if AppArch == "x64"
var
  Version: TWindowsVersion;
begin
  GetWindowsVersionEx(Version);
  Result := CheckAvx2Support(Version.Build,
    CSIsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE) <> 0);
#else
begin
  Result := True;
#endif
end;

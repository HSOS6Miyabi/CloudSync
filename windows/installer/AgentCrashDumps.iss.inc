{ WER captures fast-fail outside the dying worker. Preserve existing settings and saved dumps. }
const
  CSDumpKey = 'SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\cloudsync.exe';
  CSDumpDirectory = '%LOCALAPPDATA%\CloudSync\CrashDumps';
  CSDumpMarker = 'CloudSyncManagedV1';

function IsCloudSyncDumpPolicy(): Boolean;
var
  Marker, Kind, Count: Cardinal;
  Directory: String;
begin
  Result :=
    RegQueryDWordValue(HKLM64, CSDumpKey, CSDumpMarker, Marker) and (Marker = 1) and
    RegQueryDWordValue(HKLM64, CSDumpKey, 'DumpType', Kind) and (Kind = 1) and
    RegQueryDWordValue(HKLM64, CSDumpKey, 'DumpCount', Count) and (Count = 3) and
    RegQueryStringValue(HKLM64, CSDumpKey, 'DumpFolder', Directory) and (Directory = CSDumpDirectory);
end;

procedure RemoveCloudSyncDumpPolicy();
begin
  if not IsCloudSyncDumpPolicy() then Exit;
  RegDeleteValue(HKLM64, CSDumpKey, 'DumpType');
  RegDeleteValue(HKLM64, CSDumpKey, 'DumpCount');
  RegDeleteValue(HKLM64, CSDumpKey, 'DumpFolder');
  RegDeleteValue(HKLM64, CSDumpKey, CSDumpMarker);
  RegDeleteKeyIfEmpty(HKLM64, CSDumpKey);
end;

{ 1 enabled, 2 preconfigured, 0 unavailable. No global WER changes. }
function ConfigureCloudSyncDumpPolicy(): Integer;
begin
  Result := 0;
  if RegKeyExists(HKLM64, CSDumpKey) then
  begin
    if IsCloudSyncDumpPolicy() then Result := 1
    else begin
      Log('Preserving existing Windows Error Reporting settings for cloudsync.exe.');
      Result := 2;
    end;
    Exit;
  end;
  if RegWriteExpandStringValue(HKLM64, CSDumpKey, 'DumpFolder', CSDumpDirectory) and
     RegWriteDWordValue(HKLM64, CSDumpKey, 'DumpCount', 3) and
     RegWriteDWordValue(HKLM64, CSDumpKey, 'DumpType', 1) and
     RegWriteDWordValue(HKLM64, CSDumpKey, CSDumpMarker, 1) and IsCloudSyncDumpPolicy() then
  begin
    Result := 1;
    Log('Enabled local Windows minidumps for cloudsync.exe only.');
  end
  else Log('Windows Error Reporting settings for cloudsync.exe could not be confirmed.');
end;

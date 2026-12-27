{ Closed schema-1 census decoder. A verified process exit zero and an exact
  captured clear schema are both required; diagnostics alone never authorize. }
function CensusDecimal(S: String; MaxValue: Integer; var N: Integer): Boolean;
var I: Integer;
begin
  Result := False;
  if (Length(S) < 1) or (Length(S) > 10) then exit;
  if (Length(S) > 1) and (S[1] = '0') then exit;
  for I := 1 to Length(S) do
    if (S[I] < '0') or (S[I] > '9') then exit;
  N := StrToIntDef(S, -1);
  Result := (N >= 0) and (N <= MaxValue);
end;

function CensusField(Part, Prefix: String; var Value: String): Boolean;
begin
  Result := Copy(Part, 1, Length(Prefix)) = Prefix;
  if Result then Value := Copy(Part, Length(Prefix)+1, Length(Part));
end;

function ParseMachineCensus(Line: String; var OwnerCount, ShellCount: Integer;
  var Idle, Clear: Boolean): Boolean;
var Rest, Part, Value: String; I, Comma, Seen: Integer;
begin
  Result := False;
  OwnerCount := 0; ShellCount := 0; Idle := False; Clear := False;
  if (Length(Line) < 2) or (Length(Line) > 512) then exit;
  if (Line[1] <> '{') or (Line[Length(Line)] <> '}') then exit;
  Rest := Copy(Line, 2, Length(Line)-2); Seen := 0;
  for I := 1 to 5 do
  begin
    Comma := Pos(',', Rest);
    if I < 5 then
    begin
      if Comma = 0 then exit;
      Part := Copy(Rest, 1, Comma-1); Delete(Rest, 1, Comma);
    end else begin
      if Comma <> 0 then exit;
      Part := Rest;
    end;
    if Part = '"schema":1' then begin
      if (Seen and 1) <> 0 then exit; Seen := Seen or 1;
    end else if CensusField(Part, '"status":', Value) then begin
      if (Seen and 2) <> 0 then exit; Seen := Seen or 2;
      if Value = '"clear"' then Clear := True else if Value <> '"hold"' then exit;
    end else if CensusField(Part, '"pending_owner_directories":', Value) then begin
      if (Seen and 4) <> 0 then exit; Seen := Seen or 4;
      if not CensusDecimal(Value, 4096, OwnerCount) then exit;
    end else if CensusField(Part, '"shell_registrations":', Value) then begin
      if (Seen and 8) <> 0 then exit; Seen := Seen or 8;
      if not CensusDecimal(Value, 2147483647, ShellCount) then exit;
    end else if CensusField(Part, '"known_processes_idle":', Value) then begin
      if (Seen and 16) <> 0 then exit; Seen := Seen or 16;
      if Value = 'true' then Idle := True else if Value <> 'false' then exit;
    end else exit;
  end;
  Result := (Seen = 31) and (Clear = ((OwnerCount = 0) and (ShellCount = 0) and Idle));
end;

function MachineCensusHoldMessage(OwnerCount, ShellCount: Integer; Idle: Boolean): String;
begin
  Result := 'Uninstall paused. Shared application files have not been removed. / 卸载已暂停，共享程序文件尚未移除。';
  if ShellCount > 0 then Result := Result + #13#10 +
    'Explorer sync root registrations remaining: ' + IntToStr(ShellCount) +
    '. Each owning user should open CloudSync and safely disconnect the workspace. / 仍有 CloudSync 资源管理器同步根注册：' + IntToStr(ShellCount) + '。请由对应用户打开 CloudSync，安全断开其工作区。';
  if OwnerCount > 0 then Result := Result + #13#10 +
    'Pending registration owner records: ' + IntToStr(OwnerCount) +
    '. The owning users should finish disconnecting or recovering; do not delete unknown workspaces. / 仍有待处理的注册所有者记录：' + IntToStr(OwnerCount) + '。请由原用户完成断开或恢复，不要删除未知工作区。';
  if not Idle then Result := Result + #13#10 +
    'CloudSync processes are still running. Exit the application, sync and mount processes normally. / 仍有 CloudSync 进程运行。请正常退出应用、同步及挂载进程。';
end;

function MachineCensusSummary(OwnerCount, ShellCount: Integer; Idle: Boolean): String;
var IdleText: String;
begin
  if Idle then IdleText := 'true' else IdleText := 'false';
  Result := 'owner_pending=' + IntToStr(OwnerCount) + ' shell_registrations=' + IntToStr(ShellCount) + ' known_processes_idle=' + IdleText;
end;

function MachineCensusProcessSucceeded(Started: Boolean; ExitCode: Integer;
  Parsed, Clear: Boolean): Boolean;
begin
  Result := Started and (ExitCode = 0) and Parsed and Clear;
end;

function ParseMachineRemovalPhase(Line: String; var Phase: String): Boolean;
begin
  Result := False;
  Phase := '';
  if Line = 'MACHINE_REMOVE_PHASE_ACTIVE' then begin
    Phase := 'ACTIVE'; Result := True;
  end else if Line = 'MACHINE_REMOVE_PHASE_PREPARED' then begin
    Phase := 'PREPARED'; Result := True;
  end else if Line = 'MACHINE_REMOVE_PHASE_CLOSED_INTENT' then begin
    Phase := 'CLOSED_INTENT'; Result := True;
  end;
end;

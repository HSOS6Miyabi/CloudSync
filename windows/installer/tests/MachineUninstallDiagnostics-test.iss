#ifndef CLOUDSYNC_CENSUS_TEST_ARM
#error Explicit standalone parser-test opt-in required; no installation, registry or product process
#endif
#if Str(CLOUDSYNC_CENSUS_TEST_ARM) != "1"
#error CLOUDSYNC_CENSUS_TEST_ARM must equal 1
#endif
[Setup]
AppName=CloudSync census diagnostics parser fixture
AppVersion=1
CreateAppDir=no
Uninstallable=no
PrivilegesRequired=lowest
DisableWelcomePage=yes
OutputBaseFilename=cloudsync-census-parser-test
[Code]
#include "..\MachineUninstallDiagnostics.iss.inc"
procedure Need(Value: Boolean; LabelText: String);
begin
  if not Value then RaiseException('CS_CENSUS_PARSER_TEST_FAILED ' + LabelText);
end;
function InitializeSetup(): Boolean;
var N, S: Integer; Idle, Clear, Parsed: Boolean; MessageText, Phase: String;
begin
  Result := False; { Never install anything, even when all assertions pass. }
  Need(ParseMachineCensus('{"known_processes_idle":true,"pending_owner_directories":0,"schema":1,"shell_registrations":0,"status":"clear"}', N, S, Idle, Clear), 'clear parse');
  Need((N=0) and (S=0) and Idle and Clear, 'clear facts');
  Need(ParseMachineCensus('{"status":"hold","shell_registrations":5,"schema":1,"pending_owner_directories":2,"known_processes_idle":false}', N,S,Idle,Clear), 'mixed reordered parse');
  Need((N=2) and (S=5) and not Idle and not Clear, 'mixed facts');
  MessageText := MachineCensusHoldMessage(N,S,Idle);
  Need((Pos('同步根注册：5',MessageText)>0) and (Pos('所有者记录：2',MessageText)>0) and (Pos('仍有 CloudSync 进程运行',MessageText)>0), 'mixed message');
  Need((Pos('Uninstall paused.',MessageText)=1) and (Pos('Explorer sync root registrations remaining: 5',MessageText)>0) and (Pos('Pending registration owner records: 2',MessageText)>0) and (Pos('CloudSync processes are still running.',MessageText)>0),'English fallback and current language');
  Need(MachineCensusSummary(N,S,Idle)='owner_pending=2 shell_registrations=5 known_processes_idle=false','sanitized summary');
  MessageText := MachineCensusHoldMessage(0,5,True);
  Need((Pos('同步根注册：5',MessageText)>0) and (Pos('所有者记录',MessageText)=0) and (Pos('仍有 CloudSync 进程运行',MessageText)=0),'shell only');
  MessageText := MachineCensusHoldMessage(3,0,True);
  Need((Pos('所有者记录：3',MessageText)>0) and (Pos('同步根注册',MessageText)=0),'owner only');
  MessageText := MachineCensusHoldMessage(0,0,False);
  Need((Pos('仍有 CloudSync 进程运行',MessageText)>0) and (Pos('同步根注册',MessageText)=0),'busy only');
  Need(not ParseMachineCensus('{"status":"clear","shell_registrations":1,"schema":1,"pending_owner_directories":0,"known_processes_idle":true}',N,S,Idle,Clear),'contradictory clear');
  Need(not ParseMachineCensus('{"status":"hold","shell_registrations":0,"schema":1,"pending_owner_directories":0,"known_processes_idle":true}',N,S,Idle,Clear),'contradictory hold');
  Need(not ParseMachineCensus('{"status":"hold","shell_registrations":5,"schema":1,"schema":1,"known_processes_idle":false}',N,S,Idle,Clear),'duplicate and missing');
  Need(not ParseMachineCensus('{"status":"hold","shell_registrations":-1,"schema":1,"pending_owner_directories":0,"known_processes_idle":false}',N,S,Idle,Clear),'negative');
  Need(not ParseMachineCensus('{"status":"hold","shell_registrations":2147483648,"schema":1,"pending_owner_directories":0,"known_processes_idle":false}',N,S,Idle,Clear),'overflow');
  Need(not ParseMachineCensus('{"status":"hold","shell_registrations":1,"schema":1,"pending_owner_directories":4097,"known_processes_idle":false}',N,S,Idle,Clear),'owner overflow');
  Need(not ParseMachineCensus('{"status":"hold","shell_registrations":1,"schema":1,"pending_owner_directories":0,"known_processes_idle":false,"synthetic_private":"not-a-real-path"}',N,S,Idle,Clear),'unexpected private field');
  Need(not ParseMachineCensus('{"status":"hold","shell_registrations":01,"schema":1,"pending_owner_directories":0,"known_processes_idle":false}',N,S,Idle,Clear),'noncanonical decimal');
  Parsed := ParseMachineCensus('{"known_processes_idle":true,"pending_owner_directories":0,"schema":1,"shell_registrations":0,"status":"clear"}', N,S,Idle,Clear);
  Need(MachineCensusProcessSucceeded(True,0,Parsed,Clear),'native zero and exact clear authorize');
  Need(not MachineCensusProcessSucceeded(True,1,Parsed,Clear),'nonzero clear never authorize');
  Need(not MachineCensusProcessSucceeded(False,0,Parsed,Clear),'start failure never authorize');
  Need(not MachineCensusProcessSucceeded(True,0,False,Clear),'capture unavailable never authorize');
  Parsed := ParseMachineCensus('{"status":"hold","shell_registrations":1,"schema":1,"pending_owner_directories":0,"known_processes_idle":true}',N,S,Idle,Clear);
  Need(Parsed and not Clear and not MachineCensusProcessSucceeded(True,0,Parsed,Clear),'zero with valid hold never authorize');
  Parsed := ParseMachineCensus('{"status":"clear","shell_registrations":1,"schema":1,"pending_owner_directories":0,"known_processes_idle":true}',N,S,Idle,Clear);
  Need(not Parsed and not MachineCensusProcessSucceeded(True,0,Parsed,Clear),'zero with contradictory clear never authorize');
  Parsed := ParseMachineCensus('{"status":"clear","shell_registrations":0,"schema":1,"schema":1,"known_processes_idle":true}',N,S,Idle,Clear);
  Need(not Parsed and not MachineCensusProcessSucceeded(True,0,Parsed,Clear),'zero with malformed duplicate never authorize');
  Parsed := ParseMachineCensus('',N,S,Idle,Clear);
  Need(not Parsed and not MachineCensusProcessSucceeded(True,0,Parsed,Clear),'zero with empty output never authorize');
  Need(ParseMachineRemovalPhase('MACHINE_REMOVE_PHASE_ACTIVE', Phase) and (Phase = 'ACTIVE'), 'phase active');
  Need(ParseMachineRemovalPhase('MACHINE_REMOVE_PHASE_PREPARED', Phase) and (Phase = 'PREPARED'), 'phase prepared');
  Need(ParseMachineRemovalPhase('MACHINE_REMOVE_PHASE_CLOSED_INTENT', Phase) and (Phase = 'CLOSED_INTENT'), 'phase closed intent');
  Need(not ParseMachineRemovalPhase('', Phase) and (Phase = ''), 'phase empty reject');
  Need(not ParseMachineRemovalPhase('MACHINE_REMOVE_PHASE_HOLD', Phase) and (Phase = ''), 'phase hold reject');
  Need(not ParseMachineRemovalPhase('MACHINE_REMOVE_PHASE_ACTIVE ', Phase) and (Phase = ''), 'phase trailing space reject');
  Need(not ParseMachineRemovalPhase('machine_remove_phase_active', Phase) and (Phase = ''), 'phase lowercase reject');
  Log('CS_CENSUS_PARSER_TEST_PASS');
end;
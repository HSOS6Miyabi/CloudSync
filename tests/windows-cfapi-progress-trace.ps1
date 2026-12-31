# Validates an opt-in CLOUDSYNC_CFAPI_FETCH_TRACE=1 receipt from one provider process.
# Kernel API success is checked independently from Shell UI title progression.
# Use -RequireHandover with scope-member/participant-retired/leader-handover
# traces to require a real successful promoted-leader progress report; legacy
# receipts still validate request-level progress without exact scope evidence.
# Use -RequireVisibleTitle ONLY for real Shell copy traces with the title
# timeline marker; requires two distinct 1..99 percentages before the final
# accepted hydration transfer. Third-party archive reads do not prove Shell UI.
# Use -RequireIndexedScope for the product 512 MiB indexed Shell copy:
# exact product-owned index scope lifetime, cold source, successful native
# progress/accepted bytes and strict pre-final Shell title, with no custom
# hydration property writes. -RequireIndexedProperty retains the separate
# diagnostic property readback/clear route; it is not the product scope-only
# acceptance. -RequirePropertyCancel requires a cancelled explicit property
# lease with prior verified progress and fresh clear.
# No files are hydrated, registered, deleted, or modified by this checker.
[CmdletBinding(DefaultParameterSetName='Receipt')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='Receipt')][string]$Path,
    [Parameter(ParameterSetName='Receipt')][switch]$RequireVisibleTitle,
    [Parameter(ParameterSetName='Receipt')][switch]$RequireCancel,
    [Parameter(ParameterSetName='Receipt')][switch]$RequireHandover,
    [Parameter(ParameterSetName='Receipt')][switch]$RequireIndexedScope,
    [Parameter(ParameterSetName='Receipt')][switch]$RequireIndexedProperty,
    [Parameter(ParameterSetName='Receipt')][switch]$RequirePropertyCancel,
    [Parameter(Mandatory=$true,ParameterSetName='SelfTest')][switch]$SelfTest
)
$ErrorActionPreference = 'Stop'

function Assert-Trace([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Test-Trace([string[]]$Lines,[bool]$NeedVisible,[bool]$NeedCancel,[bool]$NeedHandover=$false) {
        $jobs = @{}; $pendingShared = @{}; $leaderWitness = @{}; $pendingRetire = @{}; $scopes = @{}; $handoffs = @()
    # Scope and request metadata can be printed after a sibling's report if
    # the first callback is suspended between insertion and its request trace.
    # Pre-index only immutable membership and denominator; the event pass
    # still validates actual retirement, reports, reads and transfer order.
    $requestMeta=@{}; $memberMeta=@{}
    foreach($line in $Lines) {
        $m=[regex]::Match($line,'cf-fetch id=(\d+) tick=\d+ event=(request|scope-member) a=(-?\d+) b=(-?\d+) hr=([0-9a-fA-F]{8})(?:\s|$)')
        if (-not $m.Success) { continue }
        $mid=$m.Groups[1].Value; $ma=[Int64]$m.Groups[3].Value; $mb=[Int64]$m.Groups[4].Value
        Assert-Trace ($m.Groups[5].Value -eq '00000000') "Invalid immutable trace metadata for request $mid"
        if ($m.Groups[2].Value -eq 'request') {
            Assert-Trace (-not $requestMeta.ContainsKey($mid) -and $ma -ge 0 -and $mb -gt 0) "Duplicate or invalid request metadata for $mid"
            $requestMeta[$mid]=@{start=$ma; total=$mb}
        } else {
            Assert-Trace (-not $memberMeta.ContainsKey($mid) -and $ma -gt 0 -and $mb -in 0,1) "Duplicate or invalid member metadata for $mid"
            $memberMeta[$mid]=@{scope=[string]$ma; initial=($mb -eq 1)}
        }
    }
    foreach($mid in $memberMeta.Keys) {
        $mm=$memberMeta[$mid]; $sid=$mm.scope
        Assert-Trace ($requestMeta.ContainsKey($mid) -and $memberMeta.ContainsKey($sid) -and $memberMeta[$sid].initial -and $memberMeta[$sid].scope -eq $sid -and $requestMeta.ContainsKey($sid) -and ($mm.initial -eq ($mid -eq $sid))) "Scope metadata lacks exact initial owner for request $mid"
    }
    $positive = 0; $advisoryBeforeAck = 0; $advisoryAtOrBehindAck = 0; $sharedHeartbeats = 0; $sharedPositiveHeartbeats = 0; $promotedPositive = 0; $completedPositive = 0; $completed = 0; $cancelled = 0; $failed = 0; $visible = $false; $shellStart = $null; $titleSamples = @(); $positiveTicks = @(); $lastAcceptedTick = $null; $acceptedReports = 0
    foreach ($line in $Lines) {
        if ($line -match 'WPS_SHELL_INTERMEDIATE\s+visible_title=true(?:\s|$)') { $visible = $true }
        if ($line -match 'WPS_SHELL_COPY_START\s+tick=(\d+)') {
            Assert-Trace ($null -eq $shellStart) 'Multiple Shell copy start markers in one receipt'
            $shellStart=[UInt64]$Matches[1]
        }
        if ($line -match 'WPS_SHELL_VISIBLE_TITLE\s+elapsed_ms,percent') {
            foreach($sample in [regex]::Matches($line,'\((\d+),\s*(\d+)\)')) {
                if ([int]$sample.Groups[2].Value -in (1..99)) { $titleSamples += [pscustomobject]@{elapsed=[UInt64]$sample.Groups[1].Value; percent=[int]$sample.Groups[2].Value} }
            }
        }
        if ($line -notmatch 'cf-fetch id=') { continue }
        Assert-Trace ($line -match 'cf-fetch id=(?<id>\d+) tick=(?<tick>\d+) event=(?<event>[a-z0-9-]+) a=(?<a>-?\d+) b=(?<b>-?\d+) hr=(?<hr>[0-9a-fA-F]{8})(?:\s|$)') 'Malformed native CFAPI trace line'
        $id = $Matches.id; $event = $Matches.event; $tick = [UInt64]$Matches.tick
        $a = [Int64]$Matches.a; $b = [Int64]$Matches.b; $hr = [Convert]::ToUInt32($Matches.hr,16)
        # A shared-transfer diagnostic emitted by the constructor can precede
        # its own request event; it changes neither progress nor delivery.
        if ($event -eq 'shared-transfer' -and -not $jobs.ContainsKey($id)) {
            Assert-Trace (-not $pendingShared.ContainsKey($id) -and $hr -eq 0 -and $a -ge 0 -and $b -gt $a) "Invalid pre-request sharing diagnostic for $id"
            $pendingShared[$id]=@{start=$a; stop=$b; tick=$tick}
            continue
        }
        if ($event -eq 'participant-retired' -and -not $jobs.ContainsKey($id)) {
            # Cancellation can retire a newly linked callback before its
            # request trace is printed. Queue the diagnostic, never the bytes.
            Assert-Trace (-not $pendingRetire.ContainsKey($id) -and $hr -eq 0 -and $a -gt 0 -and $b -eq 2) "Invalid pre-request retirement for $id"
            $pendingRetire[$id]=@{scope=[string]$a; reason=$b; tick=$tick}
            continue
        }
        if ($event -eq 'request') {
            Assert-Trace (-not $jobs.ContainsKey($id)) "Duplicate request $id (combine only one provider process per receipt)"
            Assert-Trace ($hr -eq 0 -and $a -ge 0 -and $b -gt 0 -and ([decimal]$a+[decimal]$b) -le [Int64]::MaxValue) "Invalid request range $id"
            $jobs[$id] = @{
                start=$a; total=$b; stop=$a+$b; tick=$tick; lastProgress=[Int64]0;
                delivered=$a-($a%4096); lastReadStart=[Int64]-1; lastReadLength=[Int64]0;
                transferFailed=$false; awaitingAccepted=$false; terminal=$null; positive=0; shared=$false; session=$null; heartbeatTotal=$null; heartbeatLast=[Int64]0; heartbeatEpoch=[Int64]0; scope=$null; promoted=$false; retire=$null
            }
            if ($pendingShared.ContainsKey($id)) {
                $m=$pendingShared[$id]
                Assert-Trace ($m.start -eq $a -and $m.stop -eq ($a+$b) -and $m.tick -le $tick) "Sharing diagnostic range differs from request $id"
                $jobs[$id].shared=$true; $jobs[$id].sharedDiagnostic=$true; $pendingShared.Remove($id)
            }
            if ($pendingRetire.ContainsKey($id)) {
                $jobs[$id].retire=$pendingRetire[$id]; $pendingRetire.Remove($id)
            }
            continue
        }
        Assert-Trace ($jobs.ContainsKey($id)) "Event $event before request $id"
        $job = $jobs[$id]
        Assert-Trace ($null -eq $job.terminal) "Event after terminal request $id"
        # Retirement can be traced by the cancel callback concurrently with
        # CfExecute, and may appear before or after the corresponding handoff.
        if ($event -ne 'participant-retired') {
            Assert-Trace ($tick -ge $job.tick) "Non-monotonic time for request $id"
            $job.tick=$tick
        }
        Assert-Trace (-not $job.awaitingAccepted -or $event -in 'accepted','participant-retired') "Successful transfer lacks explicit acceptance before $event for request $id"
        switch ($event) {
            'scope-member' {
                Assert-Trace ($null -eq $job.scope -and $hr -eq 0 -and $a -gt 0 -and $b -in 0,1) "Invalid scope membership for request $id"
                $sid=[string]$a; $job.scope=$sid
                if (-not $scopes.ContainsKey($sid)) { $scopes[$sid]=@{owner=$sid; epoch=[Int64]1; total=$requestMeta[$sid].total; reported=[Int64]0; initial=$false} }
                $scope=$scopes[$sid]
                if ($b -eq 1) {
                    Assert-Trace ($sid -eq $id -and -not $scope.initial -and -not $job.shared) "Invalid initial leader identity for scope $sid"
                    $scope.initial=$true
                } else {
                    Assert-Trace ($sid -ne $id) "Follower is initial scope owner for request $id"
                    $job.shared=$true
                }
                if ($null -ne $job.retire) { Assert-Trace ($job.retire.scope -eq $sid) "Retirement belongs to another scope for request $id" }
            }
            'participant-retired' {
                Assert-Trace ($null -eq $job.retire -and $hr -eq 0 -and $a -gt 0 -and $b -in 1,2,3) "Invalid duplicate or malformed retirement for request $id"
                if ($null -ne $job.scope) { Assert-Trace ($job.scope -eq [string]$a) "Retirement belongs to another scope for request $id" }
                $job.retire=@{scope=[string]$a; reason=$b; tick=$tick}
            }
            'leader-handover' {
                Assert-Trace ($null -ne $job.scope -and $job.shared -and -not $job.promoted -and $hr -eq 0 -and $a -gt 0 -and [string]$a -ne $id -and $b -eq $job.total) "Invalid handover recipient or denominator for request $id"
                $scope=$scopes[$job.scope]; $former=[string]$a
                Assert-Trace ($scope.owner -eq $former -and $memberMeta.ContainsKey($former) -and $memberMeta[$former].scope -eq $job.scope) "Handover references a different scope or nonowner for request $id"
                # The participant-retired marker can race after this trace.
                # Verify the former retirement + terminal proof after all rows.
                $handoffs += [pscustomobject]@{scope=$job.scope; former=$former; next=$id; tick=$tick}
                $scope.owner=$id; $scope.epoch++; $scope.total=$job.total; $scope.reported=[Int64]0
                $job.promoted=$true; $job.retiredDuringHandover=($null -ne $job.retire)
            }
            'shared-transfer' {
                Assert-Trace (-not $job.ContainsKey('sharedDiagnostic') -and $hr -eq 0 -and $a -eq $job.start -and $b -eq $job.stop) "Invalid sharing diagnostic for request $id"
                $job.shared=$true; $job.sharedDiagnostic=$true
            }
            'request-session' {
                Assert-Trace ($null -eq $job.session -and $hr -eq 0 -and $a -ge 0 -and $a -le [UInt32]::MaxValue -and $b -ge 0 -and $b -le [UInt32]::MaxValue) "Invalid session diagnostic for request $id"
                $job.session=$a
            }
            'read' {
                Assert-Trace ($hr -eq 0 -and -not $job.transferFailed -and $a -eq $job.delivered -and $b -gt 0 -and $b -le 4194304 -and $a -lt $job.stop -and ([decimal]$a+[decimal]$b) -le ([decimal]$job.stop+4095)) "Invalid fetch read for request $id"
                $job.lastReadStart=$a; $job.lastReadLength=$b
            }
            {$_ -in 'progress','progress2'} {
                                Assert-Trace ((-not $job.shared -or $job.promoted) -and -not $job.retiredDuringHandover) "Follower or already retired handover emitted independent advisory for request $id"
                if ($null -ne $job.scope) {
                    $scope=$scopes[$job.scope]
                    Assert-Trace ($scope.owner -eq $id -and $scope.total -eq $b) "Retired or nonowner emitted independent advisory for request $id"
                    Assert-Trace ($a -ge $scope.reported) "Advisory regressed within exact scope epoch for request $id"
                }
                Assert-Trace ($b -eq $job.total -and $a -ge $job.lastProgress -and $a -lt $b) "Non-monotonic or out-of-range progress for request $id"
                $readLimit=[Math]::Max([Int64]0,[Math]::Min([Int64]$job.total,[Int64]($job.lastReadStart+$job.lastReadLength-$job.start)))
                Assert-Trace ($job.lastReadStart -ge 0 -and $a -le $readLimit) "Progress exceeds current native read window for request $id"
                $job.lastProgress=$a
                if ($null -ne $job.scope -and $hr -lt 0x80000000L) { $scopes[$job.scope].reported=$a }
                # A successful native CfReportProviderProgress(2) is NOT the
                # same as verified/delivered bytes or a visible Explorer title.
                if ($hr -eq 0 -and $a -gt 0) {
                    $actual=[Math]::Max([Int64]0,[Math]::Min([Int64]$job.total,[Int64]($job.delivered-$job.start)))
                    if ($a -gt $actual) { $advisoryBeforeAck++ } else { $advisoryAtOrBehindAck++ }
                    $job.positive++; $positive++; $positiveTicks += $tick
                    if ($job.promoted) { $promotedPositive++ }
                    $leaderWitness["$a/$b"]=$true
                }
            }
            {$_ -in 'progress2-shared-heartbeat','progress-shared-heartbeat'} {
                Assert-Trace ($job.shared -and -not $job.promoted -and $b -gt 0 -and $a -ge 0 -and $a -lt $b) "Invalid shared heartbeat for request $id"
                if ($null -ne $job.scope) {
                    $scope=$scopes[$job.scope]
                    Assert-Trace ($scope.owner -ne $id -and $scope.total -eq $b -and $scope.reported -eq $a) "Stale or fabricated heartbeat in exact scope for request $id"
                    if ($job.heartbeatEpoch -ne $scope.epoch) {
                        Assert-Trace ($scope.epoch -gt $job.heartbeatEpoch) "Follower scope epoch went backward for request $id"
                        $job.heartbeatEpoch=$scope.epoch; $job.heartbeatTotal=$null; $job.heartbeatLast=0
                    }
                }
                Assert-Trace ($null -eq $job.heartbeatTotal -or $job.heartbeatTotal -eq $b) "Follower switched scope denominator within epoch for request $id"
                Assert-Trace ($a -ge $job.heartbeatLast) "Follower heartbeat regressed within epoch for request $id"
                # A follower's positive heartbeat repeats an earlier successful
                # leader advisory, not an independent advancement. The trace
                # deliberately omits raw transfer keys: a matching value and
                # scope total is necessary evidence, not exact group identity.
                Assert-Trace ($null -ne $job.scope -or $a -eq 0 -or $leaderWitness.ContainsKey("$a/$b")) "Follower repeated no prior successful leader value for request $id"
                $job.heartbeatTotal=$b; $job.heartbeatLast=$a
                $sharedHeartbeats++
                if ($hr -eq 0 -and $a -gt 0) { $sharedPositiveHeartbeats++ }
            }
            'transfer' {
                Assert-Trace (-not $job.transferFailed -and $a -eq $job.lastReadStart -and $a -eq $job.delivered -and $b -eq $job.lastReadLength -and $b -gt 0) "Transfer without matching contiguous read for request $id"
                if ($hr -lt 0x80000000L) { $job.delivered += $b; $job.awaitingAccepted=$true } else { $job.transferFailed=$true }
            }
            'accepted' {
                $actual=[Math]::Max([Int64]0,[Math]::Min([Int64]$job.total,[Int64]($job.delivered-$job.start)))
                Assert-Trace ($job.awaitingAccepted -and $hr -lt 0x80000000L -and $a -eq $actual -and $b -eq $job.total) "Invalid explicit CfExecute acceptance for request $id"
                $job.awaitingAccepted=$false; $acceptedReports++
                if ($null -eq $lastAcceptedTick -or $tick -gt $lastAcceptedTick) { $lastAcceptedTick=$tick }
            }
            {$_ -in 'complete','cancel','error'} {
                $actual=[Math]::Max([Int64]0,[Math]::Min([Int64]$job.total,[Int64]($job.delivered-$job.start)))
                Assert-Trace ($b -eq $job.total -and $a -eq $actual) "Terminal byte count not supported by successful transfers for request $id"
                if ($event -eq 'complete') {
                    Assert-Trace ($a -eq $b -and -not $job.transferFailed) "Premature completion for request $id"
                    $completed++
                    if ($job.positive -gt 0) { $completedPositive++ }
                } elseif ($event -eq 'cancel') { $cancelled++ }
                else {
                    Assert-Trace ($a -lt $b) "Error claimed after full delivery for request $id"
                    $failed++
                }
                $job.terminal=$event
            }
            default { throw "Unexpected native trace event $event" }
        }
    }
    Assert-Trace ($pendingShared.Count -eq 0) 'Sharing diagnostic has no matching request'
    Assert-Trace ($pendingRetire.Count -eq 0) 'Retirement diagnostic has no matching request'
    if ($NeedHandover) { Assert-Trace ($handoffs.Count -gt 0 -and $promotedPositive -gt 0) 'No exact leader handover with successful new positive advisory observed' }
    if ($scopes.Count -gt 0) {
        foreach($id in $jobs.Keys) {
            $job=$jobs[$id]
            Assert-Trace ($null -ne $job.scope -and $null -ne $job.retire -and $job.retire.scope -eq $job.scope) "Missing exact scope membership/retirement proof for request $id"
            if ($job.retire.reason -eq 1) { Assert-Trace (($job.delivered-$job.start) -ge $job.total) "Terminal retirement without complete transfer for request $id" }
            if ($job.retire.reason -eq 2) { Assert-Trace ($job.terminal -eq 'cancel') "Cancellation retirement lacks cancelled terminal for request $id" }
        }
        foreach($scope in $scopes.Values) { Assert-Trace $scope.initial 'Scope lacks initial leader identity' }
        foreach($handoff in $handoffs) {
            Assert-Trace ($null -ne $jobs[$handoff.former].retire -and $jobs[$handoff.former].scope -eq $handoff.scope -and $null -ne $jobs[$handoff.former].terminal) 'Handover former owner lacks actual retirement/terminal proof'
        }
    }
    Assert-Trace ($jobs.Count -gt 0) 'No native CFAPI requests found'
    foreach($id in $jobs.Keys) { Assert-Trace ($null -ne $jobs[$id].terminal) "Incomplete trace for request $id" }
    Assert-Trace ($completed -gt 0) 'No fully delivered native CFAPI request found'
    # A leader may be cancelled while another range on the same transfer key finishes.
    Assert-Trace ($positive -gt 0) 'No successful positive intermediate native leader progress report found'
    if ($NeedCancel) { Assert-Trace ($cancelled -gt 0) 'No native cancellation terminal found' }
    $visiblePercentages=[System.Collections.Generic.HashSet[int]]::new()
    if ($null -ne $shellStart -and $null -ne $lastAcceptedTick) {
        foreach($sample in $titleSamples) {
            if ([decimal]$shellStart+[decimal]$sample.elapsed -lt [decimal]$lastAcceptedTick) { $null=$visiblePercentages.Add($sample.percent) }
        }
    }
    $visibleDuringHydration=$visiblePercentages.Count -ge 2
    $positiveDuringCopy=$false
    if ($null -ne $shellStart -and $null -ne $lastAcceptedTick) {
        foreach($tick in $positiveTicks) { if ($tick -ge $shellStart -and $tick -lt $lastAcceptedTick) { $positiveDuringCopy=$true; break } }
    }
    if ($NeedVisible) {
        Assert-Trace ($positiveDuringCopy) 'No successful positive native report during the actual Shell copy'
        Assert-Trace ($visible -and $visibleDuringHydration) 'Fewer than two distinct visible intermediate Shell title percentages before last accepted hydration transfer (COM sink or tray progress alone is insufficient)'
    }
    [pscustomobject]@{ requests=$jobs.Count; completed=$completed; cancelled=$cancelled; errors=$failed;
        native_positive_reports=$positive; advisory_before_ack=$advisoryBeforeAck; advisory_at_or_behind_ack=$advisoryAtOrBehindAck; shared_heartbeat_attempts=$sharedHeartbeats; shared_positive_heartbeats=$sharedPositiveHeartbeats; completed_with_positive=$completedPositive; accepted_transfers=$acceptedReports; exact_scopes=$scopes.Count; leader_handovers=$handoffs.Count; promoted_positive_reports=$promotedPositive; visible_shell_title=$visible; visible_during_hydration=$visibleDuringHydration; visible_distinct_during_hydration=$visiblePercentages.Count; positive_during_shell_copy=$positiveDuringCopy }
}

# Product publication is asynchronous, so its clear can follow cf-fetch
# terminal. Keep a separate property ledger, linked only by trace request ID.
# Exact byte readback and normalized shell readback are guaranteed by the
# product's verified event contract, not inferred from any successful attempt.
function Test-PropertyTrace([string[]]$Lines,[bool]$NeedVisual,[bool]$NeedPropertyCancel,[bool]$ScopeOnly=$false) {
    $native=@{}; $props=@{}; $scope=@{}; $scopeOrder=@(); $coldElapsed=$null; $fullCold=$false; $fixtureSize=$null; $shellStart=$null; $clearMarker=$false
    $customEvents=0; $verified=0; $cleared=0; $raced=0; $aborted=0; $openedNoWrite=0; $cancelledCleared=0; $verifiedDuringCopy=0
    foreach($line in $Lines) {
        if ($ScopeOnly -and $line -match '(?:cf-property id=|^prop(?:-raw)? tick=|^PROP_(?:BEGIN|OPEN|CLEAR)=?)') { throw 'Scope-only product receipt contains custom hydration property activity' }
        if ($line -match '^(?:test [A-Za-z0-9_:]+ \.\.\. )?WPS_INDEX_SCOPE stage=(before|registered|restored) included=(\d+) exact=(\d+) default=(\d+) owned=(\d+) indexed=(\d+) outside_included=(\d+) outside_exact=(\d+) outside_default=(\d+) outside_owned=(\d+)\s*$') {
            $stage=$Matches[1]; Assert-Trace (-not $scope.ContainsKey($stage)) "Duplicate Search scope marker $stage"
            $scope[$stage]=[pscustomobject]@{included=[int]$Matches[2];exact=[int]$Matches[3];default=[int]$Matches[4];owned=[int]$Matches[5];indexed=[int]$Matches[6];outside=[string]::Join('/',@($Matches[7],$Matches[8],$Matches[9],$Matches[10]));outsideOwned=[int]$Matches[10]}
            $scopeOrder += $stage
        }
        if ($line -match '^WPS_INDEX_IDLE_COLD resident=(\d+) requests=(\d+) elapsed_ms=(\d+)\s*$') {
            Assert-Trace ($null-eq$coldElapsed -and ($scopeOrder -join ',') -eq 'before,registered' -and $Matches[1]-eq'0' -and $Matches[2]-eq'0' -and [int64]$Matches[3]-ge3000) 'Unqualified index-idle cold fixture'
            $coldElapsed=[int64]$Matches[3]
        }
        if ($line -match 'WPS_COPY_FIXTURE .*\bsize=(\d+)(?:\s|$)') { $fixtureSize=[int64]$Matches[1] }
        if ($line -match 'WPS_COPY_FULLY_DEHYDRATED resident=0 requests=0') { $fullCold=$true }
        if ($line -match '^WPS_INDEX_CLEAR active=0 transferring=0\s*$') {
            Assert-Trace (-not $clearMarker -and ($scopeOrder -join ',') -eq 'before,registered' -and @($native.Values|Where-Object {($_.flags -band 2)-ne0 -and ($null-ne$_.lastAccepted -or $_.terminal-eq'cancel')}).Count-gt0) 'Invalid independent post-copy clear marker'
            $clearMarker=$true
        }
        if ($line -match 'WPS_SHELL_COPY_START\s+tick=(\d+)') {
            Assert-Trace (-not $ScopeOnly -or (($scopeOrder -join ',') -eq 'before,registered' -and $null-ne$coldElapsed)) 'Shell copy began before indexed idle-cold scope proof'
            $shellStart=[UInt64]$Matches[1]
        }
        if ($line -match 'cf-fetch id=(\d+) tick=(\d+) event=([a-z0-9-]+) a=(-?\d+) b=(-?\d+) hr=([0-9a-fA-F]{8})(?:\s|$)') {
            $id=$Matches[1]; $tick=[UInt64]$Matches[2];$event=$Matches[3];$a=[Int64]$Matches[4];$b=[Int64]$Matches[5]
            if (-not $native.ContainsKey($id)) { $native[$id]=@{requested=$null;flags=$null;retired=$false;terminal=$null;lastAccepted=$null} }
            $n=$native[$id]
            switch($event) {
                'request' { $n.requested=$b }
                'request-session' { $n.flags=$b }
                'participant-retired' { $n.retired=$true }
                'accepted' { if($a-eq$b){$n.lastAccepted=$tick} }
                {$_ -in 'complete','cancel','error'} { $n.terminal=$event;$n.retired=$true }
            }
        }
        if ($line -notmatch 'cf-property id=') { continue }
        $customEvents++
        Assert-Trace ($scope.ContainsKey('registered') -and -not $scope.ContainsKey('restored') -and $null-ne$coldElapsed) 'Property activity outside owned indexed fixture lifecycle'
        Assert-Trace ($line -match 'cf-property id=(?<id>\d+) tick=(?<tick>\d+) event=(?<event>[a-z0-9-]+) a=(?<a>-?\d+) b=(?<b>-?\d+) hr=(?<hr>[0-9a-fA-F]{8})(?:\s|$)') 'Malformed property trace line'
        $id=$Matches.id;$tick=[UInt64]$Matches.tick;$event=$Matches.event;$a=[Int64]$Matches.a;$b=[Int64]$Matches.b;$hr=[Convert]::ToUInt32($Matches.hr,16)
        Assert-Trace ($native.ContainsKey($id) -and $null -ne $native[$id].requested -and ($native[$id].flags -band 2) -ne 0) "Property event lacks actual explicit hydration request $id"
        $n=$native[$id]
        if (-not $props.ContainsKey($id)) { $props[$id]=@{begun=$false;beginAfterRetire=$false;observed=[Int64]0;attempt=$null;attemptAfterRetire=$false;lastAttempt=[Int64]0;lastOwned=[Int64]0;wire=$false;cleared=$false;raced=$false;aborted=$false;verified=0;verifiedTicks=@();lastTick=$tick} }
        $q=$props[$id]
        # Observations and worker actions originate on different threads.
        # Their line order still witnesses publication admission; their ticks
        # need not strictly serialize across an already-admitted COM call.
        Assert-Trace (-not $q.cleared) "Property write event after verified clear for request $id"
        switch($event) {
            'observed' {
                Assert-Trace ($hr-eq0 -and $b-eq$n.requested -and $a-gt$q.observed -and $a-lt$b -and $null-eq$n.terminal -and -not $n.retired) "Invalid property source observation for request $id"
                $q.observed=$a
            }
            'begin' {
                Assert-Trace (-not $q.begun -and $hr-eq0 -and $a-eq0 -and $b-eq$n.requested) "Unqualified or duplicate property lease begin for request $id"
                $q.begun=$true;$q.beginAfterRetire=$n.retired
            }
            'attempt' {
                Assert-Trace ($q.begun -and -not $q.beginAfterRetire -and -not $n.retired -and -not $q.raced -and -not $q.aborted -and $null-eq$q.attempt -and $hr-eq0 -and $b-eq$n.requested -and $a-gt$q.lastAttempt -and $a-lt$b -and $a-le$q.observed) "Unproven or stale property attempt for request $id"
                $q.attempt=$a;$q.attemptAfterRetire=$n.retired;$q.lastAttempt=$a;$q.wire=$false
            }
            'wire' {
                Assert-Trace ($q.begun -and $null-ne$q.attempt -and -not $q.wire -and $hr-eq0) "Unpaired or duplicate property wire tuple for request $id"
                if($n.requested-le[UInt32]::MaxValue){$want=[Int64]$q.attempt;$max=[Int64]$n.requested}
                else{$max=[Int64]1000000;$want=[Int64][Math]::Floor(([decimal]$q.attempt*1000000)/[decimal]$n.requested)}
                Assert-Trace ($a-eq$want -and $b-eq$max -and $a-lt$b) "Incorrect exact/scaled property wire vector for request $id"
                $q.wire=$true
            }
            'verified' {
                Assert-Trace ($q.begun -and $q.wire -and -not $q.raced -and -not $n.retired -and -not $q.attemptAfterRetire -and $hr-eq0 -and $null-ne$q.attempt -and $a-eq$q.attempt -and $b-eq$n.requested) "Property positive verification after retirement or without exact attempted value for request $id"
                $q.lastOwned=$a;$q.attempt=$null;$q.wire=$false;$q.verified++;$q.verifiedTicks += $tick;$verified++
            }
            'raced-retire' {
                Assert-Trace ($q.begun -and $q.wire -and -not $q.raced -and $hr-eq0 -and $null-ne$q.attempt -and $a-eq$q.attempt -and $b-eq$n.requested) "Unpaired property retirement race for request $id"
                $q.raced=$true;if($q.wire){$q.lastOwned=$a};$q.attempt=$null;$q.wire=$false;$raced++
            }
            'aborted-before-write' {
                Assert-Trace ($q.begun -and $q.wire -and -not $q.aborted -and -not $q.raced -and $hr-eq1 -and $null-ne$q.attempt -and $a-eq$q.attempt -and $b-eq$n.requested) "Unpaired aborted property write for request $id"
                # No SetValue occurred; only a previous actual write can be cleared.
                $q.aborted=$true;$q.attempt=$null;$q.wire=$false;$aborted++
            }
            'clear-verified' {
                Assert-Trace ($q.begun -and $q.lastOwned-gt0 -and $null-eq$q.attempt -and $hr-eq0 -and $a-eq$q.lastOwned -and $b-eq$n.requested) "Missing fresh verified property clear or unretired clear for request $id"
                $q.cleared=$true;$cleared++
            }
            {$_ -in 'failure','skip-foreign','clear-failure','clear-skipped-foreign'} { throw "Product property acceptance unavailable: $event for request $id" }
            default { throw "Unexpected property event $event" }
        }
    }
    Assert-Trace (($scopeOrder -join ',') -eq 'before,registered,restored' -and $null-ne$coldElapsed -and (-not $fullCold -or $coldElapsed-ge10000) -and ($ScopeOnly -or $clearMarker)) 'Incomplete exact Search scope, idle-cold or independent clear receipt'
    Assert-Trace ($scope.before.included-eq0 -and $scope.before.exact-eq0 -and $scope.before.default-eq0 -and $scope.before.owned-eq0 -and $scope.before.indexed-eq0 -and $scope.registered.included-eq1 -and $scope.registered.exact-eq1 -and $scope.registered.default-eq1 -and $scope.registered.owned-eq1 -and $scope.registered.indexed-eq1 -and $scope.restored.included-eq0 -and $scope.restored.exact-eq0 -and $scope.restored.default-eq0 -and $scope.restored.owned-eq0 -and $scope.restored.indexed-eq0) 'Search scope ownership/restore receipt did not prove exact excluded -> owned include -> excluded'
    Assert-Trace ($scope.before.outsideOwned-eq0 -and $scope.before.outside-eq$scope.registered.outside -and $scope.before.outside-eq$scope.restored.outside) 'Search scope changed outside owned fixture'
    if ($ScopeOnly) {
        Assert-Trace ($null-ne$fixtureSize -and $fixtureSize-ge536870912 -and $null-ne$shellStart) 'Scope-only indexed visual fixture is smaller than 512 MiB or lacks real Shell start'
        Assert-Trace ($customEvents-eq0) 'Scope-only product path emitted custom property events'
        # The caller still runs Test-Trace with strict native success, actual
        # CfExecute acceptance and at least two visible title percents before
        # final acceptance. This scope-only branch cannot relax any of those.
        return [pscustomobject]@{indexed_scope_restored=$true;indexed_cold=$true;indexed_cold_ms=$coldElapsed;indexed_fixture_bytes=$fixtureSize;indexed_scope_only=$true;custom_hydration_property_events=0}
    }
    Assert-Trace ($verified-gt0 -and $cleared-gt0) 'No actual verified property publication and fresh clear'
    foreach($id in $props.Keys) {
        $q=$props[$id]; $n=$native[$id]
        if (-not $q.begun) { continue } # observation can be coalesced before worker admits a lease
        Assert-Trace ($null-ne$n.terminal) "Admitted property lease lacks terminal proof for request $id"
        # begin copies prior state but does not write; cancellation can win
        # before the first attempt. No clear is needed when no write occurred.
        if($q.lastOwned-eq0){Assert-Trace ($null-eq$q.attempt -and -not $q.cleared) "Unowned property clear or unresolved admitted attempt for request $id";$openedNoWrite++; continue}
        Assert-Trace ($q.cleared -and $null-eq$q.attempt) "Admitted property write lacks fresh terminal clear proof for request $id"
        if ($n.terminal-eq'cancel' -and $q.verified-gt0) { $cancelledCleared++ }
        if ($null-ne$shellStart -and $null-ne$n.lastAccepted) {
            foreach($t in $q.verifiedTicks) { if($t-ge$shellStart -and $t-lt$n.lastAccepted){$verifiedDuringCopy++} }
        }
    }
    if ($NeedVisual) {
        Assert-Trace ($null-ne$fixtureSize -and $fixtureSize-ge536870912) 'Indexed visual fixture is smaller than 512 MiB'
        Assert-Trace ($verifiedDuringCopy-ge2) 'Fewer than two actual verified property samples during the Shell copy before final accepted bytes'
    }
    if ($NeedPropertyCancel) { Assert-Trace ($cancelledCleared-gt0) 'No cancelled explicit hydration lease with actual positive verified property and fresh clear' }
    [pscustomobject]@{indexed_scope_restored=$true;indexed_cold=$true;indexed_cold_ms=$coldElapsed;independent_property_clear=$clearMarker;property_verified=$verified;property_clear_verified=$cleared;property_raced_retire=$raced;property_aborted_before_write=$aborted;property_opened_no_write=$openedNoWrite;indexed_fixture_bytes=$fixtureSize;property_cancel_clear=$cancelledCleared;property_verified_during_copy=$verifiedDuringCopy}
}

if ($SelfTest) {
    $valid = @(
        'cf-fetch id=1 tick=10 event=request a=8193 b=8192 hr=00000000',
        'cf-fetch id=1 tick=10 event=request-session a=2 b=0 hr=00000000',
        'cf-fetch id=1 tick=11 event=read a=8192 b=4096 hr=00000000',
        'cf-fetch id=1 tick=12 event=progress2 a=4095 b=8192 hr=80070057',
        'cf-fetch id=1 tick=12 event=progress a=4095 b=8192 hr=00000000',
        'cf-fetch id=1 tick=13 event=transfer a=8192 b=4096 hr=00000000',
        'cf-fetch id=1 tick=13 event=accepted a=4095 b=8192 hr=00000000',
        'cf-fetch id=1 tick=13 event=progress2 a=4095 b=8192 hr=00000000',
        'cf-fetch id=2 tick=14 event=request a=0 b=4096 hr=00000000',
        'cf-fetch id=2 tick=14 event=shared-transfer a=0 b=4096 hr=00000000',
        'cf-fetch id=2 tick=15 event=read a=0 b=4096 hr=00000000',
        'cf-fetch id=2 tick=16 event=progress2-shared-heartbeat a=4095 b=8192 hr=00000000',
        'cf-fetch id=2 tick=16 event=cancel a=0 b=4096 hr=00000000',
        'cf-fetch id=1 tick=17 event=read a=12288 b=8192 hr=00000000',
        'cf-fetch id=1 tick=18 event=transfer a=12288 b=8192 hr=00000000',
        'cf-fetch id=1 tick=18 event=accepted a=8192 b=8192 hr=00000000',
        'cf-fetch id=1 tick=19 event=complete a=8192 b=8192 hr=00000000',
        'WPS_SHELL_COPY_START tick=10',
        'WPS_SHELL_VISIBLE_TITLE elapsed_ms,percent [(0, 0), (4, 15), (6, 25)]',
        'WPS_SHELL_INTERMEDIATE visible_title=true sink=false'
    )
    $receipt=Test-Trace $valid $true $true
    Assert-Trace ($receipt.advisory_before_ack -eq 1 -and $receipt.advisory_at_or_behind_ack -eq 1 -and $receipt.native_positive_reports -eq 2 -and $receipt.shared_positive_heartbeats -eq 1) 'Pre-ack observation and accepted-data advisory were not independently recognized'
    $badCases=@(
        @{name='missing positive accepted API'; lines=@($valid|ForEach-Object{$_ -replace 'progress2? a=4095 b=8192 hr=00000000','progress a=4095 b=8192 hr=80070057'})},
        @{name='decreasing numerator'; lines=@($valid|ForEach-Object{$_ -replace 'progress a=4095 b=8192','progress a=4094 b=8192'})},
        @{name='premature 100 percent'; lines=@($valid|ForEach-Object{$_ -replace 'progress a=4095 b=8192','progress a=8192 b=8192'})},
        @{name='phantom delivered bytes'; lines=@($valid|ForEach-Object{$_ -replace 'transfer a=12288 b=8192 hr=00000000','transfer a=12288 b=8192 hr=80004005'})},
        @{name='after cancellation'; lines=@($valid+@('cf-fetch id=2 tick=20 event=progress a=1 b=8192 hr=00000000'))},
        @{name='COM sink only'; lines=@($valid|ForEach-Object{$_ -replace 'visible_title=true sink=false','visible_title=false sink=true'})},
        @{name='incomplete terminal'; lines=@($valid|Where-Object{$_ -notmatch 'event=complete'})},
        @{name='missing acceptance'; lines=@($valid|Where-Object{$_ -notmatch 'event=accepted'})},
        @{name='only post-hydration visible'; lines=@($valid|ForEach-Object{$_ -replace '\(6, 25\)','(9, 25)'})},
        @{name='advisory beyond read window'; lines=@($valid|ForEach-Object{$_ -replace 'progress2 a=4095 b=8192 hr=80070057','progress2 a=4096 b=8192 hr=80070057'})},
        @{name='accepted counter differs from transfer'; lines=@($valid|ForEach-Object{$_ -replace 'accepted a=4095 b=8192','accepted a=4096 b=8192'})},
        @{name='orphan sharing diagnostic'; lines=@($valid+@('cf-fetch id=3 tick=20 event=shared-transfer a=0 b=8192 hr=00000000'))},
        @{name='unmarked follower heartbeat'; lines=@($valid|Where-Object{$_ -notmatch 'id=2 .*event=shared-transfer'})},
        @{name='follower used own denominator'; lines=@($valid|ForEach-Object{$_ -replace 'shared-heartbeat a=4095 b=8192','shared-heartbeat a=4095 b=4096'})},
        @{name='fabricated leader heartbeat value'; lines=@($valid|ForEach-Object{$_ -replace 'shared-heartbeat a=4095 b=8192','shared-heartbeat a=4096 b=8192'})},
        @{name='single intermediate percentage'; lines=@($valid|ForEach-Object{$_ -replace ', \(6, 25\)',''})},
        @{name='duplicate same percentage only'; lines=@($valid|ForEach-Object{$_ -replace '\(6, 25\)','(6, 15)'})}
    )
    foreach($case in $badCases) {
        $rejected=$false
        try { $null=Test-Trace $case.lines $true $true } catch { $rejected=$true }
        Assert-Trace $rejected "Self-test did not reject $($case.name)"
    }
    $epochValid=@(
        'cf-fetch id=1 tick=10 event=request a=0 b=8192 hr=00000000',
        'cf-fetch id=1 tick=10 event=scope-member a=1 b=1 hr=00000000',
        'cf-fetch id=1 tick=11 event=read a=0 b=4096 hr=00000000',
        'cf-fetch id=1 tick=12 event=progress2 a=2000 b=8192 hr=00000000',
        'cf-fetch id=1 tick=13 event=transfer a=0 b=4096 hr=00000000',
        'cf-fetch id=1 tick=13 event=accepted a=4096 b=8192 hr=00000000',
        'cf-fetch id=2 tick=14 event=request a=8192 b=4096 hr=00000000',
        'cf-fetch id=2 tick=14 event=scope-member a=1 b=0 hr=00000000',
        'cf-fetch id=2 tick=14 event=shared-transfer a=8192 b=12288 hr=00000000',
        'cf-fetch id=2 tick=15 event=read a=8192 b=4096 hr=00000000',
        'cf-fetch id=2 tick=15 event=progress2-shared-heartbeat a=2000 b=8192 hr=00000000',
        'cf-fetch id=3 tick=15 event=request a=16384 b=8192 hr=00000000',
        'cf-fetch id=3 tick=15 event=scope-member a=1 b=0 hr=00000000',
        'cf-fetch id=3 tick=15 event=shared-transfer a=16384 b=24576 hr=00000000',
        'cf-fetch id=3 tick=16 event=read a=16384 b=4096 hr=00000000',
        'cf-fetch id=3 tick=16 event=progress2-shared-heartbeat a=2000 b=8192 hr=00000000',
        'cf-fetch id=1 tick=17 event=read a=4096 b=4096 hr=00000000',
        'cf-fetch id=1 tick=18 event=transfer a=4096 b=4096 hr=00000000',
        'cf-fetch id=1 tick=18 event=accepted a=8192 b=8192 hr=00000000',
        'cf-fetch id=2 tick=19 event=leader-handover a=1 b=4096 hr=00000000',
        'cf-fetch id=2 tick=19 event=progress2 a=1000 b=4096 hr=00000000',
        'cf-fetch id=1 tick=19 event=participant-retired a=1 b=1 hr=00000000',
        'cf-fetch id=1 tick=19 event=complete a=8192 b=8192 hr=00000000',
        'cf-fetch id=3 tick=20 event=progress2-shared-heartbeat a=1000 b=4096 hr=00000000',
        'cf-fetch id=2 tick=21 event=transfer a=8192 b=4096 hr=00000000',
        'cf-fetch id=2 tick=21 event=accepted a=4096 b=4096 hr=00000000',
        'cf-fetch id=2 tick=21 event=participant-retired a=1 b=1 hr=00000000',
        'cf-fetch id=2 tick=21 event=complete a=4096 b=4096 hr=00000000',
        'cf-fetch id=3 tick=22 event=leader-handover a=2 b=8192 hr=00000000',
        'cf-fetch id=3 tick=22 event=progress2 a=1000 b=8192 hr=00000000',
        'cf-fetch id=3 tick=23 event=transfer a=16384 b=4096 hr=00000000',
        'cf-fetch id=3 tick=23 event=accepted a=4096 b=8192 hr=00000000',
        'cf-fetch id=3 tick=24 event=progress2 a=4096 b=8192 hr=00000000',
        'cf-fetch id=3 tick=25 event=read a=20480 b=4096 hr=00000000',
        'cf-fetch id=3 tick=26 event=transfer a=20480 b=4096 hr=00000000',
        'cf-fetch id=3 tick=26 event=accepted a=8192 b=8192 hr=00000000',
        'cf-fetch id=3 tick=26 event=participant-retired a=1 b=1 hr=00000000',
        'cf-fetch id=3 tick=27 event=complete a=8192 b=8192 hr=00000000',
        'WPS_SHELL_COPY_START tick=10',
        'WPS_SHELL_VISIBLE_TITLE elapsed_ms,percent [(0, 0), (2, 15), (13, 25)]',
        'WPS_SHELL_INTERMEDIATE visible_title=true sink=false'
    )
    $er=Test-Trace $epochValid $true $false $true
    Assert-Trace ($er.exact_scopes -eq 1 -and $er.leader_handovers -eq 2 -and $er.promoted_positive_reports -eq 3 -and $er.completed -eq 3) 'Exact scoped handover fixture counters differ'
    $racedEpoch=@($epochValid+@(
        'cf-fetch id=4 tick=30 event=participant-retired a=4 b=2 hr=00000000',
        'cf-fetch id=5 tick=31 event=request a=32768 b=8192 hr=00000000',
        'cf-fetch id=5 tick=31 event=scope-member a=4 b=0 hr=00000000',
        'cf-fetch id=5 tick=31 event=shared-transfer a=32768 b=40960 hr=00000000',
        'cf-fetch id=5 tick=32 event=read a=32768 b=4096 hr=00000000',
        'cf-fetch id=5 tick=32 event=leader-handover a=4 b=8192 hr=00000000',
        'cf-fetch id=5 tick=33 event=progress2 a=1000 b=8192 hr=00000000',
        'cf-fetch id=5 tick=34 event=transfer a=32768 b=4096 hr=00000000',
        'cf-fetch id=5 tick=34 event=accepted a=4096 b=8192 hr=00000000',
        'cf-fetch id=4 tick=35 event=request a=0 b=4096 hr=00000000',
        'cf-fetch id=4 tick=35 event=scope-member a=4 b=1 hr=00000000',
        'cf-fetch id=4 tick=35 event=cancel a=0 b=4096 hr=00000000',
        'cf-fetch id=5 tick=36 event=read a=36864 b=4096 hr=00000000',
        'cf-fetch id=5 tick=37 event=transfer a=36864 b=4096 hr=00000000',
        'cf-fetch id=5 tick=37 event=accepted a=8192 b=8192 hr=00000000',
        'cf-fetch id=5 tick=37 event=participant-retired a=4 b=1 hr=00000000',
        'cf-fetch id=5 tick=38 event=complete a=8192 b=8192 hr=00000000'
    ))
    $rr=Test-Trace $racedEpoch $true $true $true
    Assert-Trace ($rr.exact_scopes -eq 2 -and $rr.leader_handovers -eq 3 -and $rr.cancelled -eq 1) 'Early retirement/late initial request race counters differ'
    $badEpoch=@(
        @{name='promoted owner wrong denominator';lines=@($epochValid|ForEach-Object{$_ -replace 'leader-handover a=1 b=4096','leader-handover a=1 b=8192'})},
        @{name='handover wrong former leader';lines=@($epochValid|ForEach-Object{$_ -replace 'leader-handover a=1 b=4096','leader-handover a=3 b=4096'})},
        @{name='stale old owner emits after handover';lines=@($epochValid|ForEach-Object{if($_ -match 'id=2 tick=19 event=progress2'){$_;'cf-fetch id=1 tick=19 event=progress2 a=4096 b=8192 hr=00000000'}else{$_}})},
        @{name='stale heartbeat old epoch';lines=@($epochValid|ForEach-Object{$_ -replace 'id=3 tick=20 event=progress2-shared-heartbeat a=1000 b=4096','id=3 tick=20 event=progress2-shared-heartbeat a=2000 b=8192'})},
        @{name='wrong scope member';lines=@($epochValid|ForEach-Object{$_ -replace 'id=2 tick=14 event=scope-member a=1 b=0','id=2 tick=14 event=scope-member a=9 b=0'})},
        @{name='handover lacks former retirement';lines=@($epochValid|Where-Object{$_ -notmatch 'id=1 tick=19 event=participant-retired'})},
        @{name='promoted owner regresses inside epoch';lines=@($epochValid|ForEach-Object{$_ -replace 'id=3 tick=24 event=progress2 a=4096','id=3 tick=24 event=progress2 a=999'})},
        @{name='promoted owner fake full';lines=@($epochValid|ForEach-Object{$_ -replace 'id=2 tick=19 event=progress2 a=1000','id=2 tick=19 event=progress2 a=4096'})},
        @{name='unknown retirement identity';lines=@($epochValid|ForEach-Object{$_ -replace 'id=1 tick=19 event=participant-retired a=1','id=1 tick=19 event=participant-retired a=9'})}
    )
    foreach($case in $badEpoch) {
        $rejected=$false
        try { $null=Test-Trace $case.lines $true $false $true } catch { $rejected=$true }
        Assert-Trace $rejected "Epoch self-test did not reject $($case.name)"
    }
    $propertyValid=@(
        'WPS_INDEX_SCOPE stage=before included=0 exact=0 default=0 owned=0 indexed=0 outside_included=0 outside_exact=0 outside_default=0 outside_owned=0',
        'WPS_INDEX_SCOPE stage=registered included=1 exact=1 default=1 owned=1 indexed=1 outside_included=0 outside_exact=0 outside_default=0 outside_owned=0',
        'WPS_COPY_FIXTURE root=owned-synthetic size=536871030 tail_first=false',
        'WPS_INDEX_IDLE_COLD resident=0 requests=0 elapsed_ms=10000',
        'WPS_COPY_FULLY_DEHYDRATED resident=0 requests=0',
        'WPS_SHELL_COPY_START tick=10',
        'cf-fetch id=1 tick=10 event=request a=0 b=8192 hr=00000000',
        'cf-fetch id=1 tick=10 event=request-session a=2 b=2 hr=00000000',
        'cf-fetch id=1 tick=10 event=scope-member a=1 b=1 hr=00000000',
        'cf-fetch id=1 tick=11 event=read a=0 b=4096 hr=00000000',
        'cf-property id=1 tick=12 event=observed a=2000 b=8192 hr=00000000',
        'cf-fetch id=1 tick=12 event=progress2 a=2000 b=8192 hr=00000000',
        'cf-property id=1 tick=12 event=begin a=0 b=8192 hr=00000000',
        'cf-property id=1 tick=12 event=attempt a=2000 b=8192 hr=00000000',
        'cf-property id=1 tick=12 event=wire a=2000 b=8192 hr=00000000',
        'cf-property id=1 tick=13 event=verified a=2000 b=8192 hr=00000000',
        'cf-fetch id=1 tick=14 event=transfer a=0 b=4096 hr=00000000',
        'cf-fetch id=1 tick=14 event=accepted a=4096 b=8192 hr=00000000',
        'cf-property id=1 tick=14 event=observed a=4096 b=8192 hr=00000000',
        'cf-property id=1 tick=15 event=attempt a=4096 b=8192 hr=00000000',
        'cf-property id=1 tick=15 event=wire a=4096 b=8192 hr=00000000',
        'cf-property id=1 tick=16 event=verified a=4096 b=8192 hr=00000000',
        'cf-fetch id=1 tick=17 event=read a=4096 b=4096 hr=00000000',
        'cf-fetch id=1 tick=20 event=transfer a=4096 b=4096 hr=00000000',
        'cf-fetch id=1 tick=20 event=accepted a=8192 b=8192 hr=00000000',
        'cf-fetch id=1 tick=20 event=participant-retired a=1 b=1 hr=00000000',
        'cf-fetch id=1 tick=21 event=complete a=8192 b=8192 hr=00000000',
        'cf-property id=1 tick=22 event=clear-verified a=4096 b=8192 hr=00000000',
        'WPS_SHELL_VISIBLE_TITLE elapsed_ms,percent [(0, 0), (4, 10), (7, 25)]',
        'WPS_SHELL_INTERMEDIATE visible_title=true sink=false distinct_visible=2',
        'WPS_INDEX_CLEAR active=0 transferring=0',
        'WPS_INDEX_SCOPE stage=restored included=0 exact=0 default=0 owned=0 indexed=0 outside_included=0 outside_exact=0 outside_default=0 outside_owned=0'
    )
    $null=Test-Trace $propertyValid $true $false $false
    $pr=Test-PropertyTrace $propertyValid $true $false
    Assert-Trace ($pr.property_verified-eq2 -and $pr.property_verified_during_copy-eq2 -and $pr.property_clear_verified-eq1 -and $pr.indexed_scope_restored) 'Positive indexed property fixture counters differ'
    $cancelLines=@(
        'cf-fetch id=2 tick=30 event=request a=0 b=4294967296 hr=00000000',
        'cf-fetch id=2 tick=30 event=request-session a=2 b=2 hr=00000000',
        'cf-fetch id=2 tick=30 event=scope-member a=2 b=1 hr=00000000',
        'cf-fetch id=2 tick=31 event=read a=0 b=262144 hr=00000000',
        'cf-property id=2 tick=32 event=observed a=65536 b=4294967296 hr=00000000',
        'cf-fetch id=2 tick=32 event=progress2 a=65536 b=4294967296 hr=00000000',
        'cf-property id=2 tick=32 event=begin a=0 b=4294967296 hr=00000000',
        'cf-property id=2 tick=33 event=attempt a=65536 b=4294967296 hr=00000000',
        'cf-property id=2 tick=33 event=wire a=15 b=1000000 hr=00000000',
        'cf-property id=2 tick=34 event=verified a=65536 b=4294967296 hr=00000000',
        'cf-property id=2 tick=35 event=observed a=131072 b=4294967296 hr=00000000',
        'cf-property id=2 tick=35 event=attempt a=131072 b=4294967296 hr=00000000',
        'cf-property id=2 tick=35 event=wire a=30 b=1000000 hr=00000000',
        'cf-fetch id=2 tick=36 event=participant-retired a=2 b=2 hr=00000000',
        'cf-fetch id=2 tick=36 event=cancel a=0 b=4294967296 hr=00000000',
        'cf-property id=2 tick=37 event=raced-retire a=131072 b=4294967296 hr=00000000',
        'cf-property id=2 tick=38 event=clear-verified a=131072 b=4294967296 hr=00000000'
    )
    $propertyCancel=@($propertyValid|ForEach-Object{if($_ -match '^WPS_INDEX_CLEAR'){$cancelLines;$_}else{$_}})
    $null=Test-Trace $propertyCancel $true $true $false
    $pc=Test-PropertyTrace $propertyCancel $true $true
    Assert-Trace ($pc.property_verified-eq3 -and $pc.property_clear_verified-eq2 -and $pc.property_cancel_clear-eq1 -and $pc.property_raced_retire-eq1) 'Cancelled, scaled property fixture counters differ'
    $abortLines=@(
        'cf-fetch id=3 tick=40 event=request a=0 b=4096 hr=00000000',
        'cf-fetch id=3 tick=40 event=request-session a=2 b=2 hr=00000000',
        'cf-fetch id=3 tick=40 event=scope-member a=3 b=1 hr=00000000',
        'cf-fetch id=3 tick=41 event=read a=0 b=4096 hr=00000000',
        'cf-property id=3 tick=42 event=observed a=1000 b=4096 hr=00000000',
        'cf-property id=3 tick=42 event=begin a=0 b=4096 hr=00000000',
        'cf-property id=3 tick=43 event=attempt a=1000 b=4096 hr=00000000',
        'cf-property id=3 tick=43 event=wire a=1000 b=4096 hr=00000000',
        'cf-property id=3 tick=44 event=aborted-before-write a=1000 b=4096 hr=00000001',
        'cf-fetch id=3 tick=44 event=participant-retired a=3 b=2 hr=00000000',
        'cf-fetch id=3 tick=45 event=cancel a=0 b=4096 hr=00000000'
    )
    $propertyAbort=@($propertyCancel|ForEach-Object{if($_ -match '^WPS_INDEX_CLEAR'){$abortLines;$_}else{$_}})
    $null=Test-Trace $propertyAbort $true $true $false
    $pa=Test-PropertyTrace $propertyAbort $true $true
    Assert-Trace ($pa.property_aborted_before_write-eq1 -and $pa.property_opened_no_write-eq1 -and $pa.property_clear_verified-eq2) 'Aborted-before-write must not clear an unowned tuple'
    $badProperty=@(
        @{name='dirty index before';lines=@($propertyValid|ForEach-Object{$_ -replace 'stage=before included=0','stage=before included=1'})},
        @{name='non-owned indexed scope';lines=@($propertyValid|ForEach-Object{$_ -replace 'stage=registered included=1 exact=1 default=1 owned=1','stage=registered included=1 exact=1 default=1 owned=0'})},
        @{name='outside scope changed';lines=@($propertyValid|ForEach-Object{$_ -replace 'stage=restored included=0 exact=0 default=0 owned=0 indexed=0 outside_included=0','stage=restored included=0 exact=0 default=0 owned=0 indexed=0 outside_included=1'})},
        @{name='background indexed hydration';lines=@($propertyValid|ForEach-Object{$_ -replace 'WPS_INDEX_IDLE_COLD resident=0','WPS_INDEX_IDLE_COLD resident=1'})},
        @{name='insufficient fully cold idle';lines=@($propertyValid|ForEach-Object{$_ -replace 'elapsed_ms=10000','elapsed_ms=3000'})},
        @{name='unproven property progress';lines=@($propertyValid|ForEach-Object{$_ -replace 'attempt a=2000 b=8192','attempt a=2001 b=8192'})},
        @{name='wrong property wire vector';lines=@($propertyValid|ForEach-Object{$_ -replace 'wire a=2000 b=8192','wire a=2000 b=8193'})},
        @{name='no independently read-back clear';lines=@($propertyValid|Where-Object{$_ -notmatch '^WPS_INDEX_CLEAR'})},
        @{name='no product clear';lines=@($propertyValid|Where-Object{$_ -notmatch 'event=clear-verified'})},
        @{name='clear wrong own value';lines=@($propertyValid|ForEach-Object{$_ -replace 'clear-verified a=4096 b=8192','clear-verified a=0 b=8192'})},
        @{name='no raw property readback';lines=@($propertyValid|ForEach-Object{$_ -replace 'event=verified','event=failure'})},
        @{name='implicit hydration property falsely published';lines=@($propertyValid|ForEach-Object{$_ -replace 'request-session a=2 b=2','request-session a=2 b=0'})},
        @{name='post-retire positive verification';lines=@($propertyCancel|ForEach-Object{$_ -replace 'event=raced-retire','event=verified'})},
        @{name='wrong >4GiB wire scale';lines=@($propertyCancel|ForEach-Object{$_ -replace 'wire a=15 b=1000000','wire a=16 b=1000000'})},
        @{name='too small indexed visual fixture';lines=@($propertyValid|ForEach-Object{$_ -replace 'size=536871030','size=67108982'})},
        @{name='aborted before write forged clear';lines=@($propertyAbort|ForEach-Object{if($_ -match 'id=3 tick=45 event=cancel'){$_;'cf-property id=3 tick=46 event=clear-verified a=1000 b=4096 hr=00000000'}else{$_}})},
        @{name='aborted wrong HRESULT';lines=@($propertyAbort|ForEach-Object{$_ -replace 'event=aborted-before-write a=1000 b=4096 hr=00000001','event=aborted-before-write a=1000 b=4096 hr=00000000'})},
        @{name='new attempt after retirement';lines=@($propertyCancel|ForEach-Object{if($_ -match 'id=2 tick=35 event=attempt'){'cf-fetch id=2 tick=35 event=participant-retired a=2 b=2 hr=00000000';$_}elseif($_ -notmatch 'id=2 tick=36 event=participant-retired'){$_}})},
        @{name='property event after scope restore';lines=@($propertyValid + @('cf-property id=1 tick=50 event=observed a=5000 b=8192 hr=00000000'))}
    )
    foreach($case in $badProperty){$rejected=$false;try{$null=Test-PropertyTrace $case.lines $true $false}catch{$rejected=$true};Assert-Trace $rejected "Property self-test did not reject $($case.name)"}
    $scopeValid=@($propertyValid|Where-Object{$_ -notmatch 'cf-property id=|^WPS_INDEX_CLEAR'})
    $sv=Test-Trace $scopeValid $true $false $false
    $sp=Test-PropertyTrace $scopeValid $true $false $true
    Assert-Trace ($sp.indexed_scope_only -and $sp.custom_hydration_property_events-eq0 -and $sp.indexed_scope_restored -and $sv.visible_distinct_during_hydration-ge2) 'Scope-only actual native/visual receipt did not preserve strict boundaries'
    # libtest prints the first eprintln! on the same line as its test prefix.
    # Only accept that exact known prefix, not an arbitrary substring marker.
    $scopePrefixed=@($scopeValid|ForEach-Object{if($_ -match '^WPS_INDEX_SCOPE stage=before'){ 'test windows_cloud::wps_fod_fully_dehydrated_shell_copy_progress ... '+$_ }else{$_}})
    $null=Test-Trace $scopePrefixed $true $false $false
    $prefixed=Test-PropertyTrace $scopePrefixed $true $false $true
    Assert-Trace $prefixed.indexed_scope_restored 'Rust libtest-prefixed first scope marker was not recognized'
    $badScope=@(
        @{name='custom product property writes';lines=$propertyValid},
        @{name='manual diagnostic property writes';lines=@($scopeValid+@('prop tick=12 a=1000 b=8192 set_progress=00000000'))},
        @{name='scope ownership missing';lines=@($scopeValid|ForEach-Object{$_ -replace 'stage=registered included=1 exact=1 default=1 owned=1','stage=registered included=1 exact=1 default=1 owned=0'})},
        @{name='scope restoration missing';lines=@($scopeValid|Where-Object{$_ -notmatch 'stage=restored'})},
        @{name='outside index changed';lines=@($scopeValid|ForEach-Object{$_ -replace 'stage=restored included=0 exact=0 default=0 owned=0 indexed=0 outside_included=0','stage=restored included=0 exact=0 default=0 owned=0 indexed=0 outside_included=1'})},
        @{name='scope-only source already hydrated';lines=@($scopeValid|ForEach-Object{$_ -replace 'WPS_INDEX_IDLE_COLD resident=0','WPS_INDEX_IDLE_COLD resident=4096'})},
        @{name='scope-only diagnostic-sized fixture';lines=@($scopeValid|ForEach-Object{$_ -replace 'size=536871030','size=67108982'})},
        @{name='scope-only sink not visual title';lines=@($scopeValid|ForEach-Object{$_ -replace 'visible_title=true sink=false','visible_title=false sink=true'})},
        @{name='scope-only title after final accepted';lines=@($scopeValid|ForEach-Object{$_ -replace '\(4, 10\), \(7, 25\)','(11, 10), (12, 25)'})},
        @{name='arbitrary prefix cannot spoof scope marker';lines=@($scopeValid|ForEach-Object{if($_ -match '^WPS_INDEX_SCOPE stage=before'){'untrusted prefix '+$_}else{$_}})}
    )
    foreach($case in $badScope){$rejected=$false;try{$null=Test-Trace $case.lines $true $false $false;$null=Test-PropertyTrace $case.lines $true $false $true}catch{$rejected=$true};Assert-Trace $rejected "Scope-only self-test did not reject $($case.name)"}
    "PASS native CFAPI trace checker legacy_valid=1 legacy_rejected=$($badCases.Count) epoch_valid=2 epoch_rejected=$($badEpoch.Count) property_valid=3 property_rejected=$($badProperty.Count) scope_valid=2 scope_rejected=$($badScope.Count)"
} else {
    Assert-Trace (Test-Path -LiteralPath $Path -PathType Leaf) 'Receipt file missing'
    $lines=@(Get-Content -LiteralPath $Path)
    Assert-Trace (-not ($RequireIndexedScope -and ($RequireIndexedProperty -or $RequirePropertyCancel))) 'Scope-only product mode and diagnostic custom-property mode are mutually exclusive'
    $needVisible=$RequireVisibleTitle.IsPresent -or $RequireIndexedScope.IsPresent
    $result=Test-Trace $lines $needVisible ($RequireCancel.IsPresent -or $RequirePropertyCancel.IsPresent) $RequireHandover.IsPresent
    if ($RequireIndexedScope -or $RequireIndexedProperty -or $RequirePropertyCancel) {
        $property=Test-PropertyTrace $lines $needVisible $RequirePropertyCancel.IsPresent $RequireIndexedScope.IsPresent
        foreach($entry in $property.PSObject.Properties){$result|Add-Member -NotePropertyName $entry.Name -NotePropertyValue $entry.Value}
    }
    $result | ConvertTo-Json -Compress
}

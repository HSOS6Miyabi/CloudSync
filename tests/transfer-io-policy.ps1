#requires -Version 7.0
# Source guard only. Review dependency internals, cancellation and thread counts
# separately (docs/TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$failures = [Collections.Generic.List[string]]::new()

# The cfg for these external test modules lives on their parent declaration.
$fixtures = @{
    'crates/server/src/client_conflict_repin_owned_actual.rs' = 'crates/server/src/client_conflict_repin.rs'
    'crates/drives/src/google_drive/tests.rs' = 'crates/drives/src/google_drive/mod.rs'
    'crates/direct/src/direct_shard_parallel_model.rs' = 'crates/direct/src/direct.rs'
    'crates/formats/src/large_file_chunk_writer_official_oracle.rs' = 'crates/formats/src/large_file_chunk_local.rs'
    'crates/managed/src/preview_http_viewport_fixture.rs' = 'crates/managed/src/preview_pack_repository_tests.rs'
    'sdk/rust/src/sync/safety_tests.rs' = 'sdk/rust/src/sync.rs'
}

# Mask comments, strings (including raw strings) and character literals before
# counting braces. Keep UTF-16 offsets into the original for diagnostics.
$literal = [regex]@'
//[^\r\n]*|/\*(?>[^*/]+|/(?!\*)|\*(?!/)|/\*(?<nested>)|\*/(?<-nested>))*(?(nested)(?!))\*/|\b(?:br|cr|r)(?<hash>#+)"(?s:.*?)"\k<hash>|"(?>[^"\\]+|\\[\s\S])*"|'(?:\\.|[^\\'\r\n])'
'@
$testCfg = 'cfg\s*\(\s*(?:test|all\s*\(\s*(?:windows\s*,\s*)?test\b[^()]*\))\s*\)'
$testItem = [regex]('#\s*\[\s*(?:' + $testCfg + '|(?:tokio\s*::\s*)?test(?:\([^]]*\))?)\s*\]' +
    '\s*(?:#\s*\[[^]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:mod|fn|impl)\b[^;{}]*' +
    '\{(?>[^{}]+|\{(?<depth>)|\}(?<-depth>))*(?(depth)(?!))\}')
$blank = [Text.RegularExpressions.MatchEvaluator]{ param($m) [string]::new(' ', $m.Length) }

# Keep CPU exceptions narrow. Changes to either closure need review, but
# formatting changes don't. The reader itself stays outside both closures.
$cpuKernels = @(
    'hash_pool().install(||(0..bytes.len().div_ceil(REGION)).into_par_iter().map(|i|{
        let start=i*REGION;candidates(bytes,start,(start+REGION).min(bytes.len()))
    }).collect::<Vec<_>>())'
    'hash_pool().install(||{
        let (chunks,())=rayon::join(||cuts.par_iter().copied().map(build).collect(),||{h.update_rayon(&bytes[..consumed]);});
        chunks
    })'
) | ForEach-Object {
    $tokens = [regex]::Matches($_,'\w+|\S') | ForEach-Object { [regex]::Escape($_.Value) }
    [regex]($tokens -join '\s*')
}

# A single permit bounds scrypt's memory use. The policy/index lookup must
# finish on the index executor before this CPU-only closure is scheduled.
$keyCodec = 'rayon::spawn(move || {
    let result = std::panic::catch_unwind(|| {
        #[cfg(windows)]
        if let Some(binding) = binding { return binding.verify(&payload); }
        process(&payload)
    }).ok().flatten();
    drop(payload);
    drop(permit);
    let _ = send.send(result);
})'
$keyTokens = [regex]::Matches($keyCodec,'\w+|\S') | ForEach-Object { [regex]::Escape($_.Value) }
$keyKernel = [regex]($keyTokens -join '\s*')

# Share passwords: one permit, credentials already in memory, no file or socket.
$shareCodec = 'rayon::spawn(move || {
    let _permit = permit;
    let derive = || -> Result<String> {
        if legacy {
            return Ok(legacy_hash_password(&salt, &password));
        }
        let params = scrypt::Params::new(17, 8, 1).map_err(|_| anyhow!("invalid scrypt parameters"))?;
        let mut key = Zeroizing::new([0u8; 32]);
        scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut key[..])
            .map_err(|_| anyhow!("share password derivation failed"))?;
        use base64::Engine;
        Ok(format!("{SCRYPT_PREFIX}{}", base64::engine::general_purpose::STANDARD.encode(&key[..])))
    };
    let _ = send.send(derive());
})'
$shareTokens = [regex]::Matches($literal.Replace($shareCodec,$blank),'\w+|\S') | ForEach-Object { [regex]::Escape($_.Value) }
$shareKernel = [regex]($shareTokens -join '\s*')

# Permit each reviewed service thread once, never exempt an entire file.
$namedThreads = @{
    'src/main.rs' = @('cloudsync-main') # CLI stack
    'sdk/transfer-io/src/linux_file.rs' = @('cloudsync-uring') # shared OnceLock reactor
}
$general = @{
    'blocking pool' = '\b(?:spawn_blocking|block_in_place)\b'
    'blocking HTTP' = '\breqwest\d*\s*::\s*(?:\{[^};]*?\b)?blocking\b'
    'Tokio blocking file pool' = '\btokio\s*::\s*(?:\{[^};]*?\b)?fs\b'
    'OS threads' = '\bthread\s*::\s*(?:\{[^};]*?\b)?(?:spawn|scope|Builder)\b'
    'parallel CPU API requires in-memory review' = '\brayon\s*::|\.\s*(?:into_par_iter|par_iter(?:_mut)?|par_bridge|par_chunks\w*)\s*\('
}
# Whole-file helpers are legitimate elsewhere for settings, ACLs, journals
# and metadata. File::open conveys identity and can precede IOCP binding.
$payload = '^(?:sdk/transfer-io/src/|sdk/rust/src/(?:client|parallel_\w+|strict_raw_range)\.rs$|' +
    'crates/base/src/transfer(?:/|\.rs$)|(?:crates/[\w-]+/)?src/(?:(?:client_transfers|cloud_async_io|direct_transfer_window|direct_s3_member_upload|' +
    'direct_s3_split_stream|remote_store|ftp_tokio|ssh_io|sftp_native|wps/sync/transfers)\.rs$)|crates/drives/src/(?:onedrive/(?:upload|download)|' +
    'google_drive/(?:media|writes))\.rs$|(?:crates/[\w-]+/)?src/serve/(?:parts|stream)\.rs$)'
$dataRules = @{
    'blocking payload helper' = '\bfs\s*::\s*(?:read|read_to_string|write|copy)\s*\('
    'unbounded transfer scheduling' = '\b(?:try_)?for_each_concurrent\s*\(\s*(?:None|0)\s*,|\bunbounded_channel\s*\('
    # reqwest constructs the timer at send() time. Passing that future as
    # an argument before entering the shared runtime panics in a synchronous
    # connection test even though a nested file job may appear to work.
    'HTTP dispatch constructed before entering Tokio' = '\b(?:observe|wait|wait_on)\s*\(\s*(?:[^,{};]*,\s*)?[\w.]+(?:\([^{};]*?\))?\s*\.\s*send\s*\(\s*\)'
    'private network runtime' = '\btokio\s*::\s*runtime\s*::\s*(?:Runtime\s*::\s*new|Builder\s*::\s*new_\w+)\s*\('
}
$required = @{
    'sdk/transfer-io/src/windows_file.rs' = @('\bFILE_FLAG_OVERLAPPED\b','\bCreateThreadpoolIo\s*\(','\bStartThreadpoolIo\s*\(','\bCancelThreadpoolIo\s*\(', '\bReadFile\s*\(', '\bWriteFile\s*\(')
    'crates/base/src/transfer/file_window.rs' = @('jobs\s*\.\s*len\(\)\s*<=\s*limit\b','active\s*\.\s*len\(\)\s*<\s*self\.limit\b')
    'crates/base/src/transfer/ranges.rs' = @('\.min\(\s*width\s+as\s+u64\s*\)')
    'sdk/transfer-io/src/coop.rs' = @('jobs\s*\.\s*len\(\)\s*<=\s*32\b')
}

$crates = Get-ChildItem -LiteralPath (Join-Path $root 'crates') -Directory | Where-Object Name -CNE 'vendor' | ForEach-Object { "crates/$($_.Name)/src" }
foreach ($dir in @('src','sdk/transfer-io/src','sdk/rust/src') + $crates) {
    $files = Get-ChildItem -LiteralPath (Join-Path $root $dir) -File -Recurse -Filter '*.rs'
    if (!$files) { throw "Missing Rust sources in $dir" }
    foreach ($file in $files) {
        $path = [IO.Path]::GetRelativePath($root,$file.FullName).Replace('\','/')
        $source = [IO.File]::ReadAllText($file.FullName)
        if ($fixtures.ContainsKey($path)) {
            $parent = [IO.File]::ReadAllText((Join-Path $root $fixtures[$path]))
            $decl = '(?:mod\s+' + [regex]::Escape($file.BaseName) + '\s*;|#\[path\s*=\s*"' + [regex]::Escape($file.Name) + '"\])'
            if ($parent -cmatch ("#\[$testCfg\]\s*" + $decl)) { continue }
        }
        $rules = $general.Clone()
        if ($path -cmatch $payload) { $rules += $dataRules }
        if ($path -eq 'crates/server/src/client_transfers.rs') {
            $rules['raw manifest input'] = '\bmanifest\s*\(\s*(?:std::fs::)?File::open\s*\('
        }
        if ($path -eq 'crates/drives/src/onedrive/upload.rs') {
            $rules['raw upload verification'] = '\bio::copy\s*\(\s*file\s*,|\bverify_reader\s*\([^,]+,\s*&mut\s*\*file\s*\)'
        }
        if ($path -eq 'crates/base/src/model.rs') {
            $rules['unreviewed hash pool work'] = '\bhash_pool\s*\(\s*\)\s*\.\s*install\s*\('
        }
        if (!$required.ContainsKey($path) -and $source -cnotmatch ($rules.Values -join '|') -and !$source.Contains('/*')) { continue }
        $code = $literal.Replace($source,$blank)
        if ($code -cmatch "#!\[$testCfg\]") { continue }
        $code = $testItem.Replace($code,$blank)
        if ($required.ContainsKey($path)) {
            foreach ($pattern in $required[$path]) {
                if ($code -cnotmatch $pattern) { $failures.Add("$path missing reviewed bound or IOCP API $pattern") }
            }
            $required.Remove($path)
        }
        foreach ($name in $namedThreads[$path]) {
            $site = [regex]('\bthread\s*::\s*Builder::new\(\)\s*\.name\("' + [regex]::Escape($name) + '"')
            $hit = $site.Match($source)
            if ($hit.Success) { $code = $code.Remove($hit.Index,$hit.Length).Insert($hit.Index,[string]::new(' ',$hit.Length)) }
        }
        if ($path -eq 'crates/wps/src/wps/remote_preview_pack.rs') {
            # Fixed scrypt derivations operate on passwords already in memory.
            $code = $code -creplace 'thread::scope(?=\(\|scope\|\s*\{\s*let h_rec = scope\.spawn\(\|\| RcloneCrypt::new)', '             '
        }
        if ($path -eq 'sdk/rust/src/client.rs') {
            # Small session state parsed at login, outside payload transfers.
            $code = [regex]::Replace($code,'fs::read\(path\)(?=\s*\{\s*if let Ok\(session\) = serde_json::from_slice::<SessionFile>)',$blank)
        }
        if ($path -eq 'src/key_backup.rs') {
            $code = $keyKernel.Replace($code,$blank,1)
        }
        if ($path -eq 'crates/serve/src/serve/share.rs' -and
            $code -cmatch '\bstatic PASSWORD_WORK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new\(1\);') {
            $code = $shareKernel.Replace($code,$blank,1)
        }
        if ($path -eq 'crates/base/src/model.rs') {
            foreach ($kernel in $cpuKernels) { $code = $kernel.Replace($code,$blank,1) }
            $code = [regex]::Replace($code,'rayon::(?:ThreadPoolBuilder\b|ThreadPool\b|prelude::\*)',$blank)
        }
        foreach ($key in $rules.Keys) {
            foreach ($hit in [regex]::Matches($code,$rules[$key])) {
                $line = 1 + [regex]::Matches($source.Substring(0,$hit.Index),"\n").Count
                $failures.Add(('{0}:{1} {2} ({3})' -f $path,$line,$key,$hit.Value.Trim()))
            }
        }
    }
}
foreach ($path in $required.Keys) { $failures.Add("Missing production source $path") }
# Completion-based child pipes must not regress to a thread per lane or to
# synchronous peeking. The single coordinator owns cooperative transactions.
$pump = Get-Content -LiteralPath (Join-Path $root 'windows/child_pipe_iocp.h') -Raw
foreach ($symbol in 'FILE_FLAG_OVERLAPPED','CreateIoCompletionPort','GetQueuedCompletionStatus','CancelIoEx','PIPE_REJECT_REMOTE_CLIENTS','FILE_FLAG_FIRST_PIPE_INSTANCE') {
    if ($pump -cnotmatch ('\b' + $symbol + '\b')) { $failures.Add("Child pipe pump missing $symbol") }
}
foreach ($header in 'process_runner.h','managed_workspace_picker_transport.h','direct_selection_ui.h') {
    $source = Get-Content -LiteralPath (Join-Path $root "windows/$header") -Raw
    $code = $literal.Replace($source,$blank)
    if ($code -cnotmatch '\bchild_pipe_iocp\s*::\s*Pump\b' -or
        $code -cmatch '\b(?:PeekNamedPipe|CreatePipe|CreateThread)\s*\(|\b(?:ReadFile|WriteFile)\s*\([^;{}]*,\s*(?:nullptr|NULL|0)\s*\)|\bstd\s*::\s*j?thread\b') {
        $failures.Add("windows/$header must drive overlapped child streams through the shared IOCP pump")
    }
}
# The process runner owns command pipes. A watch also owns two distinct
# inbound protocols, both consumed through a private completion port.
$commandHeaders = @(
    'dual_capacity_view.h','decision_process.h','setup_wizard.h','processor_policy_ui.h',
    'conflict_pending_decision_ui.h','explorer_joint_v3_desktop_app.h',
    'managed_local_manual.h','managed_packed_desktop_app.h'
)
$legacyPipe = '\b(?:PeekNamedPipe|CreatePipe|CreateThread)\s*\(|\bstd\s*::\s*j?thread\b'
foreach ($header in $commandHeaders) {
    $source = Get-Content -LiteralPath (Join-Path $root "windows/$header") -Raw
    $code = $literal.Replace($source,$blank)
    if ($code -cmatch $legacyPipe -or
        $code -cnotmatch '\b(?:process_runner\s*::\s*run_process|decision_process\s*::\s*Capture)\b') {
        $failures.Add("windows/$header must use the shared IOCP command runner")
    }
}
$inputReceiver = Get-Content -LiteralPath (Join-Path $root 'windows/pipe_input_iocp.h') -Raw
$code = $literal.Replace($inputReceiver,$blank)
foreach ($pattern in '\bCreateIoCompletionPort\s*\(','\bGetQueuedCompletionStatus\s*\(','\bCancelIoEx\s*\(','\bcompletion\s*\(\s*count\s*,\s*0\s*\)') {
    if ($code -cnotmatch $pattern) { $failures.Add("Inbound pipe receiver missing $pattern") }
}
foreach ($header in 'main.cpp','binary_event_pipe.h') {
    $source = Get-Content -LiteralPath (Join-Path $root "windows/$header") -Raw
    $code = $literal.Replace($source,$blank)
    if ($code -cmatch $legacyPipe -or $code -cnotmatch '\bpipe_input_iocp\s*::\s*Receiver\s*<') {
        $failures.Add("windows/$header must poll inbound messages using a stable IOCP receiver")
    }
}
# FileWindow must keep siblings running during the owner's network confirmation.
# The TCP regression separately checks progress without a second receive().
$window = Get-Content -LiteralPath (Join-Path $root 'crates/base/src/transfer/file_window.rs') -Raw
if ($literal.Replace($window,$blank) -cnotmatch '\bdispatch\s*::\s*service\s*\(') {
    $failures.Add('FileWindow lacks an independently scheduled transport visitor.')
}
# A tray refresh must also be safe for a removed or online-only file.
# Verify the one Shell query separately from Rust payload calls. Keep a
# regression here even when UI smoke tests cannot run on a CI desktop.
$icons = Get-Content -Raw -LiteralPath (Join-Path $root 'windows/recent_activity_icons.h')
$icons = $icons -creplace '(?s)/\*.*?\*/|//[^\r\n]*', ''
$queries = [regex]::Matches($icons, '\bSHGetFileInfo\w*\s*\((?<args>[^;]+?)\)\s*(?:\|\||;|\))')
if ($queries.Count -ne 1 -or
    $queries[0].Groups['args'].Value -cnotmatch '^\s*name\.c_str\(\)\s*,' -or
    $queries[0].Groups['args'].Value -cnotmatch '\bSHGFI_USEFILEATTRIBUTES\b' -or
    $icons -cnotmatch '\bname\s*=\s*L"item"\s*\+\s*key\.extension\s*;' -or
    $icons -cnotmatch '\bsuffix\s*\(\s*std::move\(extension\)\s*\)') {
    $failures.Add('Recent activity must request the Shell association with a synthetic name and supplied attributes.')
}
if ($icons -cmatch '\b(?:CreateFile\w*|GetFileAttributes\w*|Extract\w*Icon\w*|SHCreateItem\w*|GetThumbnail\w*|GetFileFromPath\w*|SHGFI_PIDL|SHGFI_EXETYPE|IShellItemImageFactory|std::filesystem)\b') {
    $failures.Add('Recent activity icons must not inspect the real file, its embedded icon or its thumbnail.')
}
if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
Write-Output 'Transfer I/O source checks passed for core, shared I/O, WPS SDK, IOCP child streams and tray association icons.'

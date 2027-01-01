# Collects fixed ownership booleans for files that the hosted user creates.
# A diagnostic, not business acceptance. Used by both hosted Windows core jobs.
$ErrorActionPreference = 'Stop'
$env:CLOUDSYNC_OWN_OWNER_DIAGNOSTIC = '1'
$env:CLOUDSYNC_USN_ACCESS = 'off'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows') {
  throw 'Hosted Windows diagnostic scope not qualified'
}
$test = 'managed_local_security::platform::hosted_owner_diagnostic::hosted_created_fixture_owner_boolean_diagnostic'
$target = @()
if ($env:RUNNER_ARCH -ceq 'ARM64') { $target = @('--target','aarch64-pc-windows-msvc') }
elseif ($env:RUNNER_ARCH -cne 'X64') { throw 'Unexpected diagnostic runner architecture' }
$PSNativeCommandUseErrorActionPreference = $false
$out = @(cargo test --locked @target --lib $test -- --ignored --exact --nocapture --test-threads=1 2>&1 | ForEach-Object { $_.ToString() })
$code = $LASTEXITCODE
# Only fixed diagnostic booleans and count; never echo arbitrary
# cargo/native error payload, user SIDs, ownership or ACL content.
$seen = @{}
$row = '^OWN_OWNER_DIAGNOSTIC (ordinary_temp_root|ordinary_directory|ordinary_file|explicit_private_directory|explicit_private_child_directory|explicit_private_child_file) owner_is_user=(true|false) owner_is_default=(true|false) dacl_present=(true|false) dacl_protected=(true|false)$'
$single = '^OWN_OWNER_DIAGNOSTIC (token_default_is_user|ordinary_file_fingerprint_qualified|create_private_qualified|private_child_file_fingerprint_qualified)=(true|false)$'
foreach($line in $out) {
  $pos = $line.IndexOf('OWN_OWNER_DIAGNOSTIC ',[StringComparison]::Ordinal)
  if($pos -lt 0) { continue }
  $marker = $line.Substring($pos).Trim()
  if ($marker -cmatch $row) { $key=$Matches[1] }
  elseif ($marker -cmatch $single) { $key=$Matches[1] }
  else { throw 'Malformed diagnostic row; not emitted' }
  if($seen.ContainsKey($key)) { throw 'Duplicate owned diagnostic row' }
  $seen[$key]=$marker
}
$required = @('token_default_is_user','ordinary_temp_root','ordinary_directory','ordinary_file','ordinary_file_fingerprint_qualified','create_private_qualified')
foreach($name in $required) {
  if(!$seen.ContainsKey($name)) { throw 'Required owned diagnostic row absent' }
}
if($seen['create_private_qualified'] -ceq 'OWN_OWNER_DIAGNOSTIC create_private_qualified=true') {
  foreach($name in @('explicit_private_directory','explicit_private_child_directory','explicit_private_child_file','private_child_file_fingerprint_qualified')) {
    if(!$seen.ContainsKey($name)) { throw 'Qualified private fixture child diagnostic absent' }
  }
} else {
  foreach($name in @('explicit_private_child_directory','explicit_private_child_file','private_child_file_fingerprint_qualified')) {
    if($seen.ContainsKey($name)) { throw 'Rejected private fixture unexpectedly observed child' }
  }
}
foreach($key in ($seen.Keys|Sort-Object)) { Write-Output $seen[$key] }
$running = @($out -cmatch '^running 1 test$')
$passed = @($out -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;')
if($code -ne 0 -or $running.Count -ne 1 -or $passed.Count -ne 1) {
  throw 'Owned diagnostic did not finish exactly one naturally passing test'
}
Write-Output 'OWN_OWNER_DIAGNOSTIC_COLLECTION_COMPLETE business_acceptance=false'

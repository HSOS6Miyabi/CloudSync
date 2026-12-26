# Ordinary machine package staging

The normal build uses the existing paired GUI and agent inputs and creates
`<BuildDirectory>/installer-stage` on a first run. It no longer removes an
existing staging tree. A failure leaves its new output in place for diagnosis.
Do not remove a directory simply to make packaging pass.

For a repeat package of the **same qualified binaries**, select a new direct
stage child and a new output path. This requires no additional C++/Rust build
when the normal input pair, the captcha helper and other dependencies exist:

```powershell
$build = (Resolve-Path -LiteralPath 'windows/build').Path
$tag = [guid]::NewGuid().ToString('N')
$stage = Join-Path $build "installer-stage-$tag"
$out = Join-Path (Get-Location) "dist/installer-$tag"
./windows/installer/build.ps1 -BuildDirectory $build -StageDirectory $stage -OutputDirectory $out -Architecture x64 -AgentPath target/release/cloudsync.exe
```

Use the correct agent/GUI artifact paths and architecture for your actual build.
The default stage remains fixed for the CI portable-artifact step. The optional
`StageDirectory` does not apply to signed Worker or isolated agent-identity
packaging, whose own manifests define exact output paths.

The ordinary stage copies files with create-new semantics; the WPS runtime
copy selects the target Windows architecture and skips exact unrelated runtime
subtrees before copying. It never deletes the source or prunes a copied tree.
Unexpected existing output, linked paths or collisions stop the build. This is
a local staging check, not a security boundary against an adversarial developer
account or proof that the resulting setup was installed.

Run the isolated synthetic path/copy gate with a new local fixture path:

```powershell
./tests/windows-normal-package-stage-gate.ps1 -FixtureRoot (Join-Path $env:LOCALAPPDATA ("cs-stage-fixture-" + [guid]::NewGuid().ToString("N")))
```

The fixture is retained and does not execute ISCC, product binaries, a package,
network requests or registry operations.

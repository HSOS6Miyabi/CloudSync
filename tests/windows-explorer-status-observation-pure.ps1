# Pure source-bound regression: no dot sourcing, Add-Type, native or UI calls.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'windows-explorer-native-status-observation.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'observer source parse failed'}
$functions=@($ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -ceq 'Test-StatusObservationMatches'},$false))
if($functions.Count -ne 1){throw 'observer matcher not unique'}
$bodyText=$functions[0].Body.Extent.Text.Trim().Substring(1,$functions[0].Body.Extent.Text.Trim().Length-2)
$paramHeader=if($null -eq $functions[0].Body.ParamBlock -and $functions[0].Parameters.Count -gt 0){'param('+(($functions[0].Parameters|ForEach-Object{$_.Extent.Text}) -join ',')+")`n"}else{''}
$match=[scriptblock]::Create($paramHeader+$bodyText)
function Observation([string]$id='row|cell',[string]$text='green',[double]$right=20,[string]$header='Status',[string]$source='table'){
    [pscustomobject]@{identity=$id;text=$text;header=$header;source=$source;bounds=[pscustomobject]@{Left=0;Top=0;Right=$right;Bottom=16}}
}
$a=Observation
if(!(& $match $a (Observation))){throw 'exact bound observation rejected'}
foreach($b in @((Observation -id 'other|cell'),(Observation -id ''),(Observation -text 'blue'),(Observation -right 21),(Observation -header 'Other'),(Observation -source 'pixels'),(Observation -right ([double]::NaN)),(Observation -right 0))){
    if(& $match $a $b){throw 'different observation accepted'}
}
$degenerate=Observation -right 0
if(& $match $degenerate $degenerate){throw 'zero extent accepted'}
